"""Who was seen logged in on a device, from what the agents already send (table ``device_user``, migration 0054).

The agents report sessions as telemetry, and the gateway hands the rows of those feeds to :func:`observe_batch`:

* **Linux** ``user_events`` (agent ``log_sources``): a session from utmp/wtmp is ``login|logout|dead user=… tty=…
  host=… pid=…``; an sshd login accepted in the auth log or the journal is ``login_ok user=… target=… src=… port=…
  method=…``. The same rows also come from the scheduled query ``priv_login_session_events`` (the same table).
  ``priv_remote_login_history`` is deliberately NOT read: it comes from the agent's LiveQuery ``last`` table, whose
  wtmp reader assumes the x86_64 record size, and every session it lists is already in ``user_events``.
* **Windows** ``windows_logged_in_users`` (WTS sessions, scheduled query): ``session_id, user, domain, station, state``
  with ``_op`` = ``snapshot`` (the sessions that exist now), ``added`` (a session appeared since the last run) or
  ``removed``. The query runs every hour and only sends what changed, with a full snapshot once a day.

What is kept per (device, account): the last time it was seen logged in (``last_seen_at``), how (``kind``: console,
ssh, rdp, remote), from where (``origin``), on which terminal or station, the last logon and logoff **events** seen,
and for Windows the state of the session when last seen. The most recent account is copied onto the device
(``device.last_user*``), so the endpoint always shows its last logged-in user.

What this is not:

* **Not a live session list.** A logon is an event or an hourly snapshot: a Windows session that never changes is
  re-read once a day, a Linux logout whose record was lost leaves the session without an end. The answer carries the
  times, and "open" only ever means "no logoff seen".
* **Not complete on every host.** A distribution without utmp/wtmp only shows SSH logins (from the journal); a server
  nobody logs into shows nobody, which is the right answer; service accounts never appear (they do not log in).
* **Not an identity.** The name is what the host recorded. A domain user on Linux has no uid the agent can resolve.

The same logon can arrive several times (utmp and wtmp, the auth line, the scheduled copy of the table): every write
is an upsert that keeps the newest observation, so repetition and late delivery change nothing. No counts are kept,
because they would count deliveries, not logons.
"""

import re
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, delete, func, not_, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.models import Device, DeviceUser
from openedr.timeutil import iso, to_utc, utc_now

LINUX_EVENT_FEEDS = frozenset(
    {"user_events", "priv_login_session_events", "linux/priv_login_session_events", "user_events_linux"}
)
WINDOWS_FEEDS = frozenset({"windows_logged_in_users", "windows/windows_logged_in_users"})
FEEDS = LINUX_EVENT_FEEDS | WINDOWS_FEEDS

KINDS = ("console", "ssh", "rdp", "remote", "unknown")
# Accounts kept per device (the most recently seen) and how long one that stopped logging in stays.
MAX_USERS = 200
RETENTION = timedelta(days=365)
MAX_ROWS_PER_BATCH = 500
FUTURE_SLACK = timedelta(seconds=120)
# An sshd "Accepted" line and the utmp record of the same login land within moments of each other.
SAME_LOGIN = timedelta(minutes=2)

_SESSION = re.compile(r"^(login|logout|dead) user=(\S+) tty=(\S+) host=(\S*) pid=\d+$")
_SSH_LOGIN = re.compile(r"^login_ok user=(\S+) target=(\S*) src=(\S*) port=\S* method=\S*$")
# utmp entries that are terminals opened inside a session, not logons.
_NOT_A_LOGON = re.compile(r"^(tmux|screen|mosh|:pts)", re.IGNORECASE)
_WINDOWS_OPEN = frozenset({"active", "connected", "disconnected", "idle", "shadow", "connect_query"})


@dataclass(frozen=True)
class Seen:
    """An account seen logged in at ``at``. ``logon``: a logon event (as opposed to a session that was there)."""

    key: str
    name: str
    domain: str
    account_id: str
    kind: str
    origin: str
    terminal: str
    session_state: str
    source: str
    at: datetime
    logon: bool
    first: datetime | None = None
    last_logon: datetime | None = None


@dataclass(frozen=True)
class Left:
    """A session that ended at ``at``: of ``key`` (Windows) or on ``terminal`` (Linux, the record often has no name)."""

    key: str
    terminal: str
    at: datetime


def display(name: str, domain: str = "") -> str:
    return f"{domain}\\{name}" if domain else name


def _text(value: Any, limit: int) -> str:
    """A bounded printable value, or '' (the agent's "-" for an empty field is empty too)."""
    text = str(value if value is not None else "").strip()
    if text == "-" or len(text) > limit or not text.isprintable():
        return ""
    return text


def _name(value: Any, *, spaces: bool) -> str:
    """An account name worth keeping. The agent replaces implausible ones with ``<redacted-user>`` (they are often a
    password typed at the user prompt): those, and anything with markup-like characters, are not accounts."""
    text = _text(value, 128)
    if not text or text.startswith("<") or any(c in text for c in '<>"/') or (not spaces and " " in text):
        return ""
    return text


def _when(columns: dict[str, str], observed: datetime, now: datetime, *, trust_item_time: bool) -> datetime | None:
    """When it happened: the row's own ``time`` (Unix seconds) when it is plausible. The item's timestamp is the
    event's time for the table feed and the runner's clock for a scheduled query, so only the first may stand in."""
    raw = str(columns.get("time") or "")
    if raw.isascii() and raw.isdigit() and len(raw) <= 11:
        at = datetime.fromtimestamp(int(raw), UTC)
        if now - RETENTION <= at <= now + FUTURE_SLACK:
            return at
        return None
    return to_utc(observed) if trust_item_time else None


def _linux_kind(tty: str, host: str) -> str:
    if not host or host.startswith(":") or tty.startswith(("tty", ":", "seat")):
        return "console"
    return "remote"


def _linux_event(columns: dict[str, str], observed: datetime, now: datetime, trust: bool) -> Seen | Left | None:
    message = str(columns.get("message") or "")
    uid = str(columns.get("uid") or "")
    account_id = uid if uid.isdigit() and uid != "4294967295" and len(uid) <= 10 else ""
    session = _SESSION.match(message)
    if session is not None:
        what, user, tty, host = session.groups()
        tty, host = _text(tty, 64), _text(host, 255)
        at = _when(columns, observed, now, trust_item_time=trust)
        if at is None or _NOT_A_LOGON.match(host):
            return None
        if what != "login":
            return Left("", tty, at) if tty else None
        name = _name(user, spaces=False)
        if not name:
            return None
        kind = _linux_kind(tty, host)
        origin = host if kind == "remote" else ""
        return Seen(name, name, "", account_id, kind, origin, tty, "", "utmp", at, True)
    ssh = _SSH_LOGIN.match(message)
    if ssh is not None:
        user, target, src = ssh.groups()
        name = _name(user, spaces=False) or _name(target, spaces=False)
        at = _when(columns, observed, now, trust_item_time=trust)
        if not name or at is None:
            return None
        return Seen(name, name, "", account_id, "ssh", _text(src, 255), "", "", "auth_log", at, True)
    return None


def _windows(columns: dict[str, str], observed: datetime) -> Seen | Left | None:
    name = _name(columns.get("user"), spaces=True)
    if not name:
        return None
    domain = _name(columns.get("domain"), spaces=True)
    key = display(name, domain).lower()
    at = to_utc(observed)
    op = str(columns.get("_op") or "snapshot")
    if op == "removed":
        return Left(key, "", at)
    station = _text(columns.get("station"), 64)
    state = _text(columns.get("state"), 16).lower()
    low = station.lower()
    kind = "rdp" if low.startswith("rdp") else "console" if low == "console" else "unknown"
    account_id = _text(columns.get("sid"), 64)  # not sent today: kept when a later agent adds it
    return Seen(key, name, domain, account_id, kind, "", station, state, "wts", at, op == "added")


def read(feed: str, columns: dict[str, str], observed: datetime, now: datetime | None = None) -> Seen | Left | None:
    """What one feed row says about who is logged in, or None when it says nothing (or nothing plausible)."""
    now = now or utc_now()
    if feed in WINDOWS_FEEDS:
        return _windows(columns, observed)
    if feed in LINUX_EVENT_FEEDS:
        return _linux_event(columns, observed, now, trust=feed == "user_events")
    return None


def _merge(seen: list[Seen]) -> list[Seen]:
    """One observation per account (an upsert cannot touch a row twice): the newest, with what the others add."""
    best: dict[str, Seen] = {}
    for s in sorted(seen, key=lambda s: s.at):
        first = s.first or s.at
        logon = s.at if s.logon else None
        old = best.get(s.key)
        if old is None:
            best[s.key] = replace(s, first=first, last_logon=logon)
            continue
        kind = s.kind
        if s.kind == "unknown" or (
            s.kind == "remote" and old.kind == "ssh" and s.origin == old.origin and s.at - old.at < SAME_LOGIN
        ):
            kind = old.kind
        best[s.key] = replace(
            s,
            kind=kind,
            account_id=s.account_id or old.account_id,
            terminal=s.terminal or old.terminal,
            first=min(old.first or old.at, first),
            last_logon=max(filter(None, (old.last_logon, logon)), default=None),
        )
    return list(best.values())


def _upsert(db: Session, device: Device, seen: list[Seen]) -> None:
    t = DeviceUser.__table__
    stmt = pg_insert(t).values(
        [
            {
                "tenant_id": device.tenant_id,
                "device_id": device.id,
                "account_key": s.key,
                "name": s.name,
                "domain": s.domain,
                "account_id": s.account_id,
                "kind": s.kind,
                "origin": s.origin,
                "terminal": s.terminal,
                "session_state": s.session_state,
                "source": s.source,
                "first_seen_at": s.first or s.at,
                "last_seen_at": s.at,
                "last_logon_at": s.last_logon,
            }
            for s in seen
        ]
    )
    new = stmt.excluded
    newer = new.last_seen_at >= t.c.last_seen_at
    same_origin = new.origin == t.c.origin
    # The utmp record of a login sshd already named is still an SSH login, whichever of the two arrives first.
    utmp_after_ssh = and_(
        newer, new.kind == "remote", t.c.kind == "ssh", same_origin, new.last_seen_at - t.c.last_seen_at < SAME_LOGIN
    )
    ssh_after_utmp = and_(
        not_(newer),
        new.kind == "ssh",
        t.c.kind == "remote",
        same_origin,
        t.c.last_seen_at - new.last_seen_at < SAME_LOGIN,
    )
    kind = case(
        (or_(utmp_after_ssh, ssh_after_utmp), "ssh"),
        (and_(newer, new.kind != "unknown"), new.kind),
        else_=t.c.kind,
    )
    db.execute(
        stmt.on_conflict_do_update(
            constraint="uq_device_user_account",
            set_={
                "name": case((newer, new.name), else_=t.c.name),
                "domain": case((newer, new.domain), else_=t.c.domain),
                "account_id": case((and_(newer, new.account_id != ""), new.account_id), else_=t.c.account_id),
                "kind": kind,
                "origin": case((newer, new.origin), else_=t.c.origin),
                "terminal": case((and_(newer, new.terminal != ""), new.terminal), else_=t.c.terminal),
                "session_state": case((newer, new.session_state), else_=t.c.session_state),
                "source": case((newer, new.source), else_=t.c.source),
                "first_seen_at": func.least(t.c.first_seen_at, new.first_seen_at),
                "last_seen_at": func.greatest(t.c.last_seen_at, new.last_seen_at),
                "last_logon_at": func.greatest(t.c.last_logon_at, new.last_logon_at),  # NULLs are ignored
            },
        )
    )


def _close(db: Session, device: Device, left: Left) -> None:
    where = [DeviceUser.device_id == device.id, DeviceUser.last_seen_at <= left.at]
    if left.key:
        where.append(DeviceUser.account_key == left.key)
    else:
        # A Linux logout names the terminal, often not the user: it ends whoever was last seen on it and has no end.
        where += [
            DeviceUser.terminal == left.terminal,
            or_(DeviceUser.last_logoff_at.is_(None), DeviceUser.last_logoff_at < DeviceUser.last_seen_at),
        ]
    db.execute(
        update(DeviceUser)
        .where(*where)
        .values(last_logoff_at=func.greatest(DeviceUser.last_logoff_at, left.at), session_state="")
        .execution_options(synchronize_session=False)
    )


def observe_batch(db: Session, device: Device, rows: list[tuple[str, dict[str, str], datetime]]) -> int:
    """Applies the session rows of one telemetry batch (``(feed, columns, observed_at)``) to the device's users and
    to the device's last user. Returns how many observations were applied."""
    if not rows:
        return 0
    now = utc_now()
    seen: list[Seen] = []
    left: list[Left] = []
    snapshot_at: datetime | None = None
    for feed, columns, observed in rows[:MAX_ROWS_PER_BATCH]:
        if (feed in WINDOWS_FEEDS) != (device.os == "windows"):
            continue  # a Linux feed name from a Windows host, or the other way round: not this contract
        found = read(feed, columns, observed, now)
        if isinstance(found, Seen):
            seen.append(found)
            if feed in WINDOWS_FEEDS and str(columns.get("_op") or "snapshot") == "snapshot":
                snapshot_at = max(snapshot_at or found.at, found.at)
        elif isinstance(found, Left):
            left.append(found)
    if not seen and not left:
        return 0
    if snapshot_at is not None:
        # A snapshot lists every session that exists: the ones it does not list are over.
        db.execute(
            update(DeviceUser)
            .where(
                DeviceUser.device_id == device.id,
                DeviceUser.session_state != "",
                DeviceUser.last_seen_at < snapshot_at,
            )
            .values(session_state="")
            .execution_options(synchronize_session=False)
        )
    if seen:
        _upsert(db, device, _merge(seen))
    for item in sorted(left, key=lambda item: item.at):
        _close(db, device, item)
    if seen:
        _refresh_device(db, device)
        _trim(db, device.id)
    return len(seen) + len(left)


def _refresh_device(db: Session, device: Device) -> None:
    top = db.execute(
        select(DeviceUser)
        .where(DeviceUser.device_id == device.id)
        .order_by(DeviceUser.last_seen_at.desc(), DeviceUser.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if top is None:
        return
    db.refresh(top)
    shown = display(top.name, top.domain)
    if (device.last_user, device.last_user_at, device.last_user_kind) != (shown, top.last_seen_at, top.kind):
        device.last_user, device.last_user_at, device.last_user_kind = shown, top.last_seen_at, top.kind


def _trim(db: Session, device_id: uuid.UUID) -> None:
    extra = (
        select(DeviceUser.id)
        .where(DeviceUser.device_id == device_id)
        .order_by(DeviceUser.last_seen_at.desc(), DeviceUser.id.desc())
        .offset(MAX_USERS)
    )
    db.execute(delete(DeviceUser).where(DeviceUser.id.in_(extra)).execution_options(synchronize_session=False))


def purge(db: Session, now: datetime | None = None) -> int:
    """Forgets accounts not seen for :data:`RETENTION` (the device's own last user stays on the device)."""
    cutoff = (now or utc_now()) - RETENTION
    return db.execute(delete(DeviceUser).where(DeviceUser.last_seen_at < cutoff)).rowcount or 0


def session_of(u: DeviceUser) -> str:
    """``open``: seen logged in and no logoff seen since (never "is logged in now"); ``closed``; ``unknown`` when the
    source reports logons only (an SSH login read from the auth log has no logout record)."""
    if u.source == "wts":
        return "open" if u.session_state in _WINDOWS_OPEN else "closed"
    if u.last_logoff_at is not None and u.last_logoff_at >= u.last_seen_at:
        return "closed"
    return "open" if u.source == "utmp" else "unknown"


def view(u: DeviceUser) -> dict[str, Any]:
    return {
        "name": u.name,
        "domain": u.domain,
        "display": display(u.name, u.domain),
        "account_id": u.account_id,
        "kind": u.kind,
        "origin": u.origin,
        "terminal": u.terminal,
        "session": session_of(u),
        "session_state": u.session_state,
        "source": u.source,
        "first_seen_at": iso(u.first_seen_at),
        "last_seen_at": iso(u.last_seen_at),
        "last_logon_at": iso(u.last_logon_at),
        "last_logoff_at": iso(u.last_logoff_at),
    }


def last_user(device: Device) -> dict[str, Any] | None:
    """The device's last logged-in user, from the device row (None: no logon seen from this device yet)."""
    if not device.last_user or device.last_user_at is None:
        return None
    return {
        "display": device.last_user,
        "seen_at": iso(device.last_user_at),
        "kind": device.last_user_kind or "unknown",
    }


def users(db: Session, device: Device, limit: int = 50) -> dict[str, Any]:
    where = (DeviceUser.device_id == device.id, DeviceUser.tenant_id == device.tenant_id)
    total = db.scalar(select(func.count()).select_from(DeviceUser).where(*where)) or 0
    rows = db.execute(
        select(DeviceUser).where(*where).order_by(DeviceUser.last_seen_at.desc(), DeviceUser.id.desc()).limit(limit)
    ).scalars()
    return {"items": [view(u) for u in rows], "total": total, "kept": MAX_USERS, "retention_days": RETENTION.days}


def devices_of(tenant_id: uuid.UUID, account: str) -> Any:
    """Subquery: the devices of the tenant where ``account`` was seen logged in. ``account`` is a name (any case) or
    ``domain\\name``."""
    needle = account.strip().lower()
    return select(DeviceUser.device_id).where(
        DeviceUser.tenant_id == tenant_id,
        or_(func.lower(DeviceUser.name) == needle, func.lower(DeviceUser.account_key) == needle),
    )
