"""Relational model (PostgreSQL). Schema changes go through Alembic (``backend/migrations``).

Rules enforced here and by tests:

* every customer-owned row carries a non-null ``tenant_id``;
* every timestamp is ``timestamptz`` and written in UTC;
* credentials (enrollment tokens, agent session bearers, console refresh tokens) are stored
  only as SHA-256 digests, never in clear.

Logical delete (migration 0061, ``openedr/deletion.py``, docs/features/exclusao.md): ``alert``,
``investigation_case`` and ``device`` carry ``deleted_at``/``deleted_by``/``delete_reason``. A deleted row is
absent for every read:

* alerts and cases: :func:`_hide_deleted` adds ``deleted_at IS NULL`` to EVERY ORM ``SELECT`` that names
  :class:`Alert` or :class:`InvestigationCase` (lists, counts, joins, subqueries, ``Session.get``), unless the
  statement carries the execution option ``include_deleted`` (:data:`INCLUDE_DELETED`: the trash, restore, purge
  and the ingest's dedup). Raw SQL (``text()``) and Core ``exists()`` are not ORM statements: they must filter
  ``deleted_at`` themselves (tests/test_deletion.py scans for them).
* devices: explicit, :meth:`Device.visible` in every console read, because the gateway must keep finding a
  deleted device (it answers 410 to its agent) and the alerts of a deleted device stay in the queue (their joins
  with ``device`` must not lose them). The CHECK ``ck_device_deleted_retired`` keeps a deleted device out of
  ``active``/``blocked``: whatever counts or serves active devices (seats, policy, rollouts, the silence job)
  never sees one.
"""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    event,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, ORMExecuteState, Session, mapped_column, with_loader_criteria

from openedr.timeutil import utc_now


class Base(DeclarativeBase):
    type_annotation_map = {  # noqa: RUF012
        datetime: DateTime(timezone=True),
        uuid.UUID: UUID(as_uuid=True),
        dict[str, Any]: JSONB,
    }


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


class VendorKeyRevocation(Base):
    """Tenant-scoped immutable supplier-key denylist (raw Ed25519 public-key SHA-256)."""

    __tablename__ = "vendor_key_revocation"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(512))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    # Ed25519 signature of the API over (tenant, fingerprint, id, created_by): revocation_authz.py. NULL only
    # for rows from before migration 0029 until an operator authorizes them; the signer refuses those.
    authz_signature: Mapped[str | None] = mapped_column(String(128))
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint", name="uq_vendor_key_revocation"),
        CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="ck_vendor_key_fingerprint"),
        CheckConstraint("length(reason) BETWEEN 8 AND 512", name="ck_vendor_key_reason"),
        CheckConstraint(
            "authz_signature IS NULL OR authz_signature ~ '^[0-9a-f]{128}$'", name="ck_vendor_key_authorization"
        ),
    )


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    RESPONDER = "responder"
    ADMIN = "admin"


ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.RESPONDER: 2, Role.ADMIN: 3}


class Tenant(Base):
    __tablename__ = "tenant"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    disabled_at: Mapped[datetime | None]
    disabled_reason: Mapped[str | None] = mapped_column(String(256))
    # Users with at least this role must use MFA (None = optional for everyone). Default: every user
    # (migration 0044; it was "admin"). An explicit choice also has a ``tenant_setting`` row.
    mfa_min_role: Mapped[str | None] = mapped_column(String(16), default="viewer")
    # Tombstone: data purged with `openedr purge-tenant`; the row and its audit trail stay.
    purged_at: Mapped[datetime | None]
    # Sensor silenced (migration 0043, openedr/silence.py): NULL = the platform default (OPENEDR_SILENCE_*).
    silence_enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    silence_server_after_s: Mapped[int | None] = mapped_column(Integer)
    silence_workstation_after_s: Mapped[int | None] = mapped_column(Integer)
    silence_workstation_severity: Mapped[str | None] = mapped_column(String(16))
    # Migration 0045: refuse the session refresh of a device that holds no registered key (legacy keyless agents
    # authenticate with the bearer alone, which a copy of the credential can replay). Off by default.
    require_pop: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))


class TenantSetting(Base):
    """A tenant security setting chosen explicitly (openedr.tenant_settings, migration 0044). No row: the
    tenant follows the default in code, so a stricter default reaches it; a row is never overridden."""

    __tablename__ = "tenant_setting"
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), primary_key=True)
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class User(Base):
    __tablename__ = "app_user"
    __table_args__ = (CheckConstraint("role in ('viewer','analyst','responder','admin')", name="ck_app_user_role"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    username: Mapped[str] = mapped_column(String(128), unique=True)
    full_name: Mapped[str | None] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(254))
    role: Mapped[str] = mapped_column(String(16), default=Role.VIEWER.value)
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    password_hash: Mapped[str] = mapped_column(String(255))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)
    last_login_at: Mapped[datetime | None]
    password_changed_at: Mapped[datetime | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Who issued the current credential (created the account or last reset its password). An account
    # whose credential the requester issued is not an independent approver (R2-01).
    credential_issued_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # TOTP (openedr.mfa): secrets sealed with OPENEDR_MFA_KEY; recovery codes as SHA-256 digests.
    mfa_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    mfa_pending_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    mfa_enabled_at: Mapped[datetime | None]
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger)
    mfa_recovery: Mapped[list[str]] = mapped_column(JSONB, default=list)
    mfa_login_jti: Mapped[str | None] = mapped_column(String(64))  # the only mfa_token accepted (single use)
    # Migration 0067: the shadow user of a service account (same id; API v1, openedr/service_principal.py). No usable
    # password; login, refresh and MFA refuse it; it never appears in the user list or the assignee pickers.
    is_service: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))


class LoginThrottle(Base):
    """Failed console logins per (username, client address) and per username."""

    __tablename__ = "login_throttle"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    window_start: Mapped[datetime] = mapped_column(default=utc_now)
    blocked_until: Mapped[datetime | None]


class ConsoleSession(Base):
    """A refresh-token family. Refresh tokens rotate; presenting a rotated one revokes the family."""

    __tablename__ = "console_session"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True)
    previous_refresh_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    rotated_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoke_reason: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(256))


class EnrollmentToken(Base):
    __tablename__ = "enrollment_token"
    __table_args__ = (CheckConstraint("max_uses is null or max_uses > 0", name="ck_enroll_max_uses"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    display_prefix: Mapped[str] = mapped_column(String(12))
    group_name: Mapped[str | None] = mapped_column(String(128))
    tags: Mapped[dict[str, Any]] = mapped_column(default=dict)
    max_uses: Mapped[int | None] = mapped_column(Integer)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    # Re-authentication of an existing device's session with this token (contract §1.2, option 2).
    # Off by default: only the token that enrolled the device may do it, and only when enabled.
    allow_session_reauth: Mapped[bool] = mapped_column(Boolean, default=False)
    # Migration 0045: the agent may choose its own group (``group`` of POST /enroll) when the token fixes none.
    # Off for new tokens; tokens that existed before the migration keep the old behavior.
    allow_agent_group: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class DeviceState(StrEnum):
    ACTIVE = "active"
    BLOCKED = "blocked"  # gateway answers 403: the agent tolerates it, then exits 53
    # The three below answer 410 with a code on every agent route (contract §10): the agent stops, exits 54.
    DEREGISTERED = "deregistered"  # the agent asked to leave (uninstall): 410 device_removed
    REVOKED = "revoked"  # an operator removed it: 410 device_revoked
    SUPERSEDED = "superseded"  # the same host enrolled again (superseded_by): 410 device_superseded


class IsolationState(StrEnum):
    NOT_ISOLATED = "not_isolated"
    ISOLATION_PENDING = "isolation_pending"
    ISOLATED = "isolated"
    RELEASE_PENDING = "release_pending"
    UNKNOWN = "unknown"


class Device(Base):
    __tablename__ = "device"
    __table_args__ = (
        CheckConstraint("state in ('active','blocked','deregistered','revoked','superseded')", name="ck_device_state"),
        CheckConstraint("os in ('linux','windows')", name="ck_device_os"),
        Index("ix_device_tenant_machine", "tenant_id", "machine_id_hash"),
        # The seat count (openedr/seats.py): active and blocked devices of every tenant. Migration 0046.
        Index("ix_device_seat_occupying", "id", postgresql_where=text("state IN ('active','blocked')")),
        # Logical delete (migration 0061): deleting an active or blocked device revokes it, and nothing brings a
        # deleted device back to those states (restore clears the deletion only).
        CheckConstraint("deleted_at IS NULL OR state NOT IN ('active','blocked')", name="ck_device_deleted_retired"),
        Index("ix_device_deleted", "deleted_at", postgresql_where=text("deleted_at IS NOT NULL")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    hostname: Mapped[str] = mapped_column(String(255))
    machine_id_hash: Mapped[str | None] = mapped_column(String(128))
    arch: Mapped[str | None] = mapped_column(String(32))
    agent_version: Mapped[str | None] = mapped_column(String(64))
    cloud_provider: Mapped[str | None] = mapped_column(String(32))
    instance_id: Mapped[str | None] = mapped_column(String(128))
    os_name: Mapped[str | None] = mapped_column(String(255))
    kernel_version: Mapped[str | None] = mapped_column(String(128))
    group_name: Mapped[str] = mapped_column(String(128), default="default")
    tags: Mapped[dict[str, Any]] = mapped_column(default=dict)
    state: Mapped[str] = mapped_column(String(16), default=DeviceState.ACTIVE.value)
    possible_clone_of: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Set when the same machine re-enrolled as a new device (state superseded); the old row is kept for history.
    superseded_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    enrollment_token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("enrollment_token.id", ondelete="SET NULL")
    )
    enrolled_at: Mapped[datetime] = mapped_column(default=utc_now)
    last_seen_at: Mapped[datetime | None]
    last_status_at: Mapped[datetime | None]
    isolation_state: Mapped[str] = mapped_column(String(24), default=IsolationState.NOT_ISOLATED.value)
    isolation_changed_at: Mapped[datetime | None]
    # Last time a container_events row arrived for this host: the console shows the Containers tab only on hosts that
    # run containers (openedr/container_isolation.py, ``summary``). Updated at most once per CONTAINERS_SEEN_EVERY.
    containers_seen_at: Mapped[datetime | None]
    status_snapshot: Mapped[dict[str, Any]] = mapped_column(default=dict)
    state_changed_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)
    # Onda 4 round 2 (migration 0023, contract §16): the device's own update ring; NULL = its group's ring
    # (release_ring_group), else the default ring (openedr/release_rings.py).
    release_ring: Mapped[str | None] = mapped_column(ForeignKey("release_ring.name", ondelete="SET NULL"))
    # Contract C4 (migration 0026): the platform the agent runs on, from ``POST /enroll`` (``os``, default
    # ``linux``: every agent before the Windows one) and kept current by ``POST /status`` (``operatingSystem``,
    # ``isServer``, ``osVersion``). ``is_server`` NULL = never reported.
    os: Mapped[str] = mapped_column(String(16), default="linux", server_default="linux")
    os_version: Mapped[str | None] = mapped_column(String(64))
    is_server: Mapped[bool | None]
    # Sensor silenced (migration 0043, openedr/silence.py): the last contact before the silence that raised the
    # open SENSOR-SILENCED alert ``silence_alert_id``, and the device class the threshold came from (``server`` |
    # ``workstation``). NULL = not silenced. Health reads them (device_health ``presence``).
    silenced_since: Mapped[datetime | None]
    silenced_kind: Mapped[str | None] = mapped_column(String(16))
    silence_alert_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Migration 0045. The source address of the last request the device made (a /64 for IPv6, openedr/pkg_access.py
    # uses it to tell a known host from a stranger on the package routes), and the moment the agent asked to
    # deregister without a proof the platform can verify (an administrator confirms it; openedr/deregistration.py).
    last_ip: Mapped[str | None] = mapped_column(String(64))
    deregister_requested_at: Mapped[datetime | None]
    # Migration 0054 (openedr/device_users.py): the account most recently seen logged in on the device
    # ("name" or "domain\\name"), when it was seen and how (console, ssh, rdp, remote, unknown). NULL = no logon
    # seen from this device yet. The accounts themselves are in ``device_user``.
    last_user: Mapped[str | None] = mapped_column(String(260))
    last_user_at: Mapped[datetime | None]
    last_user_kind: Mapped[str | None] = mapped_column(String(16))
    # Logical delete (migration 0061, openedr/deletion.py): hidden from the console, purged after
    # ``deleted_retention_days``. NOT filtered automatically (see the module docstring): use :meth:`visible`.
    deleted_at: Mapped[datetime | None]
    deleted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    delete_reason: Mapped[str | None] = mapped_column(Text)

    @classmethod
    def visible(cls) -> Any:
        """The condition of every console read of devices: not deleted."""
        return cls.deleted_at.is_(None)


class DevicePresence(Base):
    """The agent's command channel (contract §10.3), kept out of the wide ``device`` row: the command poll and
    the push stream (contract §9) write here often, and neither should rewrite the device's snapshot nor wait
    on its row lock (``openedr/presence.py``, migration 0020)."""

    __tablename__ = "device_presence"
    __table_args__ = (
        # Open streams per tenant (the tenant quota of the push channel). The table has fillfactor 70
        # (migration 0020): room for HOT updates of the timestamps.
        Index("ix_device_presence_tenant_stream", "tenant_id", postgresql_where=text("stream_id IS NOT NULL")),
    )
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    polled_at: Mapped[datetime | None]  # last GET …/commands/… (granularity presence.POLL_MARK_S)
    # The device's current push stream: "<opened µs>.<id>" (push.Stream.token), NULL when none.
    stream_id: Mapped[str | None] = mapped_column(String(64))
    stream_opened_at: Mapped[datetime | None]  # PostgreSQL's clock when the stream was claimed
    stream_seen_at: Mapped[datetime | None]  # refreshed by the gateway worker holding the stream
    stream_closed_at: Mapped[datetime | None]  # when the current stream ended (push.release, migration 0043)
    # Replacements of the device's stream in the current window (push.REPLACE_WINDOW_S): two machines sharing
    # one credential must not take the stream from each other in a loop.
    stream_replacements: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    stream_replacements_since: Mapped[datetime | None]


class DeviceIdentity(Base):
    """Device key and hardware fingerprint baseline (agent contract ``identidade-dispositivo.md``, migration 0032).

    No row (or ``public_key`` NULL) = a legacy device: its session refreshes as before, without proof of
    possession. Once a key is registered (at enrollment, or late on the first valid proof of an agent enrolled
    before the identity existed), every refresh must carry a ``pop`` signed by it."""

    __tablename__ = "device_identity"
    __table_args__ = (
        CheckConstraint("state in ('ok','fingerprint_changed','cloned')", name="ck_device_identity_state"),
        CheckConstraint("key_source in ('enroll','late')", name="ck_device_identity_key_source"),
    )
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    public_key: Mapped[str | None] = mapped_column(String(64))  # Ed25519, lowercase hex
    key_source: Mapped[str | None] = mapped_column(String(16))
    key_registered_at: Mapped[datetime | None]
    # The baseline the clone verdict compares against: per-component hashes (machine_id, product_uuid, macs).
    baseline_fingerprint: Mapped[str | None] = mapped_column(String(32))
    baseline_components: Mapped[dict[str, Any] | None]
    baseline_set_at: Mapped[datetime | None]
    baseline_seen_at: Mapped[datetime | None]  # last valid proof whose fingerprint matched the baseline
    # Last valid proof whose fingerprint did NOT match: with the baseline seen around the same time, two copies.
    changed_fingerprint: Mapped[str | None] = mapped_column(String(32))
    changed_components: Mapped[dict[str, Any] | None]
    changed_seen_at: Mapped[datetime | None]
    state: Mapped[str] = mapped_column(String(24), default="ok", server_default="ok")
    state_changed_at: Mapped[datetime | None]
    last_pop_at: Mapped[datetime | None]
    last_boot_id: Mapped[str | None] = mapped_column(String(64))
    last_pop_failure: Mapped[str | None] = mapped_column(String(32))
    last_pop_failure_at: Mapped[datetime | None]


class DevicePopNonce(Base):
    """Nonces of accepted proofs of possession, kept until their timestamp leaves the window (anti-replay)."""

    __tablename__ = "device_pop_nonce"
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class DeviceSession(Base):
    """Opaque agent session bearer. Only the newest generation of an active device can refresh."""

    __tablename__ = "device_session"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    generation: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoke_reason: Mapped[str | None] = mapped_column(String(32))
    last_used_at: Mapped[datetime | None]


class DeviceUser(Base):
    """An account seen logged in on a device, with the last time, how and from where (``openedr.device_users``)."""

    __tablename__ = "device_user"
    __table_args__ = (
        UniqueConstraint("device_id", "account_key", name="uq_device_user_account"),
        Index("ix_device_user_device_seen", "device_id", "last_seen_at"),
        Index("ix_device_user_tenant_account", "tenant_id", "account_key"),
        Index("ix_device_user_seen", "last_seen_at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    # "name" on Linux (case kept), "domain\\name" lowercased on Windows.
    account_key: Mapped[str] = mapped_column(String(280))
    name: Mapped[str] = mapped_column(String(128))
    domain: Mapped[str] = mapped_column(String(128), default="")
    # The uid (Linux, when the agent resolved it) or the SID (Windows, when the agent sends it); '' otherwise.
    account_id: Mapped[str] = mapped_column(String(64), default="")
    kind: Mapped[str] = mapped_column(String(16), default="unknown")
    origin: Mapped[str] = mapped_column(String(255), default="")
    terminal: Mapped[str] = mapped_column(String(64), default="")
    # Windows: the WTS state when last seen ('' = no session known). Always '' on Linux.
    session_state: Mapped[str] = mapped_column(String(16), default="")
    source: Mapped[str] = mapped_column(String(16))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    last_logon_at: Mapped[datetime | None]
    last_logoff_at: Mapped[datetime | None]


class DeviceLoss(Base):
    """What a status added to the agent's loss counters, and the interval it covers (``openedr.loss_history``)."""

    __tablename__ = "device_loss"
    __table_args__ = (Index("ix_device_loss_device_at", "device_id", "at"), Index("ix_device_loss_at", "at"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    # The previous status and the one that showed the loss.
    since: Mapped[datetime]
    at: Mapped[datetime]
    # The oldest telemetry a queue loss of this row can have held (``since`` when the queue lost nothing).
    reach_from: Mapped[datetime]
    sensor_restarts: Mapped[int] = mapped_column(Integer, default=0)
    sensor_samples: Mapped[int] = mapped_column(BigInteger, default=0)
    sensor_events: Mapped[int] = mapped_column(BigInteger, default=0)
    sensor_alerts: Mapped[int] = mapped_column(BigInteger, default=0)
    dropped_rows: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_batches: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_items: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_ttl: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_quota: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_corrupt: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_too_large: Mapped[int] = mapped_column(BigInteger, default=0)
    # Agent contract telemetria-perdas §4 (migration 0059): rows pruned from the local journal before the queue (the
    # reach of a queue loss) and losses the agent counted without a gap.
    rows_pruned: Mapped[int] = mapped_column(BigInteger, default=0)
    gaps_evicted: Mapped[int] = mapped_column(BigInteger, default=0)


class DeviceLossGap(Base):
    """One interval in which one source of the agent's sensor lost events (``<telemetryLoss><gap>``, migration 0059).
    Delivered at least once: unique per device and ``gap_id``."""

    __tablename__ = "device_loss_gap"
    __table_args__ = (
        UniqueConstraint("device_id", "gap_id", name="uq_device_loss_gap_device_gap"),
        Index("ix_device_loss_gap_device_end", "device_id", "end_at"),
        Index("ix_device_loss_gap_end", "end_at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    gap_id: Mapped[str] = mapped_column(String(96))
    source: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope: Mapped[str | None] = mapped_column(String(160), nullable=True)
    start_at: Mapped[datetime]
    end_at: Mapped[datetime]
    count: Mapped[int] = mapped_column(BigInteger, default=0)
    received_at: Mapped[datetime]


class InvestigationCase(Base):
    """A tenant-owned investigation, with a lifecycle independent of its detections."""

    __tablename__ = "investigation_case"
    __table_args__ = (
        CheckConstraint("status in ('open','closed')", name="ck_investigation_case_status"),
        CheckConstraint("priority in ('critical','high','medium','low')", name="ck_investigation_case_priority"),
        Index("ix_investigation_case_queue", "tenant_id", "status", "updated_at", "id"),
        Index("ix_investigation_case_deleted", "deleted_at", postgresql_where=text("deleted_at IS NOT NULL")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    title: Mapped[str] = mapped_column(String(160))
    priority: Mapped[str] = mapped_column(String(16), default="medium")
    status: Mapped[str] = mapped_column(String(16), default="open")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    closed_at: Mapped[datetime | None]
    classification: Mapped[str | None] = mapped_column(String(32))
    resolution: Mapped[str | None] = mapped_column(Text)
    # Logical delete (migration 0061): hidden from every ORM read (module docstring); its detections keep
    # ``case_id`` and show no case until a restore, the purge sets it NULL (FK ``ON DELETE SET NULL``).
    deleted_at: Mapped[datetime | None]
    deleted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    delete_reason: Mapped[str | None] = mapped_column(Text)
    # Deleted along with its last detection (openedr/deletion.py, migration 0062): restoring that detection brings the
    # case back too; a case an administrator deleted on purpose stays deleted.
    deleted_with_last_detection: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))


class InvestigationCaseEvent(Base):
    __tablename__ = "investigation_case_event"
    __table_args__ = (Index("ix_investigation_case_event_timeline", "case_id", "at", "id"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("investigation_case.id", ondelete="CASCADE"))
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    actor_name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32))
    at: Mapped[datetime] = mapped_column(default=utc_now)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)


class CaseCorrelation(Base):
    """What a case correlates on (openedr/auto_cases.py, migration 0068): the keys of its detections (process, lineage,
    login session, foreign image, hash, remote address), the devices and the time span. ``auto``: the platform opened
    the case; a case an analyst opened gets a row when a detection is linked to it, so a later detection of the same
    process or session joins it too (never by time proximity alone)."""

    __tablename__ = "case_correlation"
    __table_args__ = (
        Index("ix_case_correlation_keys", "keys", postgresql_using="gin"),
        Index("ix_case_correlation_recent", "tenant_id", "last_alert_at"),
    )
    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigation_case.id", ondelete="CASCADE"), primary_key=True
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    auto: Mapped[bool] = mapped_column(Boolean, default=False)
    keys: Mapped[list[str]] = mapped_column(JSONB, default=list)
    devices: Mapped[list[str]] = mapped_column(JSONB, default=list)
    # alert ids linked by time proximity only (migration 0069): in the case, but their keys never pull others in
    weak: Mapped[list[str]] = mapped_column(JSONB, default=list)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    first_alert_at: Mapped[datetime]
    last_alert_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class CaseAttachment(Base):
    __tablename__ = "case_attachment"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("investigation_case.id", ondelete="CASCADE"), index=True)
    note_id: Mapped[int] = mapped_column(ForeignKey("investigation_case_event.id", ondelete="CASCADE"), unique=True)
    filename: Mapped[str] = mapped_column(String(160))
    media_type: Mapped[str] = mapped_column(String(32))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    content: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)


class ServiceAccount(Base):
    __tablename__ = "service_account"
    __table_args__ = (Index("ix_service_account_tenant_created", "tenant_id", "created_at"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    name: Mapped[str] = mapped_column(String(100))
    scopes: Mapped[list[str]] = mapped_column(JSONB)
    feeds: Mapped[list[str]] = mapped_column(JSONB)
    ip_allowlist: Mapped[list[str]] = mapped_column(JSONB)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    # Migration 0067 (API v1, docs/features/api-v1.md): the shadow user (same id) acts with ``max_role``; response
    # actions only on the devices of ``device_group_ids`` (NULL = all) and at most ``action_cap_per_hour``
    # containment/remediation actions per rolling hour. ``previous_token_hash`` keeps the old secret alive until
    # ``previous_expires_at`` after a rotation.
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), unique=True)
    max_role: Mapped[str] = mapped_column(String(16), default=Role.VIEWER.value)
    device_group_ids: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    action_cap_per_hour: Mapped[int] = mapped_column(Integer, default=20, server_default=text("20"))
    last_used_at: Mapped[datetime | None]
    last_used_ip: Mapped[str | None] = mapped_column(String(64))
    previous_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    previous_expires_at: Mapped[datetime | None]
    updated_at: Mapped[datetime | None]


class ApiIdempotency(Base):
    """An ``Idempotency-Key`` of a v1 response action (migration 0067): per caller, kept 24 h. The same key with the
    same request returns the action already made; with another request, 409 ``idempotency_conflict``."""

    __tablename__ = "api_idempotency"
    __table_args__ = (UniqueConstraint("user_id", "key", name="uq_api_idempotency_user_key"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(128))
    request_hash: Mapped[str] = mapped_column(String(64))
    action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)


class ActionState(StrEnum):
    REQUESTED = "requested"  # waiting for a second operator's approval
    QUEUED = "queued"  # approved, waiting for a signed envelope and the agent's poll
    DELIVERED = "delivered"  # the agent fetched the envelope
    ACCEPTED = "accepted"  # first ack: the agent verified the signature and started
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"  # the agent refused it (signature, expiry, unsupported kind)
    EXPIRED = "expired"
    CANCELLED = "cancelled"


TERMINAL_ACTION_STATES = {
    ActionState.SUCCEEDED,
    ActionState.FAILED,
    ActionState.REJECTED,
    ActionState.EXPIRED,
    ActionState.CANCELLED,
}


class Action(Base):
    __tablename__ = "action"
    __table_args__ = (Index("ix_action_device_state", "device_id", "state"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("investigation_case.id", ondelete="SET NULL"), index=True
    )
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    app_id: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    state: Mapped[str] = mapped_column(String(16), default=ActionState.QUEUED.value)
    reason: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    approved_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]
    delivered_at: Mapped[datetime | None]
    delivery_count: Mapped[int] = mapped_column(Integer, default=0)
    accepted_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    result: Mapped[dict[str, Any]] = mapped_column(default=dict)
    envelope: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    envelope_signed_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)
    # Live Discover: the run (one query on many devices) this LiveQuery action belongs to.
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("live_query_run.id", ondelete="SET NULL"), index=True)


class ContainerIsolation(Base):
    """Network isolation of ONE container of a Linux host (``openedr.container_isolation``, migration 0057).

    ``state`` uses the host isolation's values (``IsolationState``): ``*_pending`` while a ``ContainerIsolation``
    action is in flight (``prior_state`` keeps what to return to), confirmed only by the agent (the action's
    result or the ``<containerIsolation>`` of its status). ``container_id`` is the full id the agent reported (or,
    until it does, the id the operator asked for: a 12+ hex prefix is renamed to the full id on the result)."""

    __tablename__ = "container_isolation"
    __table_args__ = (
        UniqueConstraint("device_id", "container_id", name="uq_container_isolation_device_container"),
        CheckConstraint(
            "state in ('not_isolated','isolation_pending','isolated','release_pending','unknown')",
            name="ck_container_isolation_state",
        ),
        CheckConstraint("source in ('console','policy')", name="ck_container_isolation_source"),
        CheckConstraint(
            "ended_reason IS NULL OR ended_reason in ('expired','container_gone','released')",
            name="ck_container_isolation_ended_reason",
        ),
        Index("ix_container_isolation_tenant_state", "tenant_id", "state"),
        Index("ix_container_isolation_device_state", "device_id", "state"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    container_id: Mapped[str] = mapped_column(String(128))
    container_name: Mapped[str | None] = mapped_column(String(128))
    image: Mapped[str | None] = mapped_column(String(256))
    runtime: Mapped[str | None] = mapped_column(String(32))
    cgroup: Mapped[str | None] = mapped_column(String(512))
    state: Mapped[str] = mapped_column(String(24), default=IsolationState.NOT_ISOLATED.value)
    # ``console`` (an operator's action) or ``policy`` (the agent's automatic containment, no action).
    source: Mapped[str] = mapped_column(String(16), default="console")
    rule: Mapped[str | None] = mapped_column(String(128))
    since: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    exclusions: Mapped[list[str]] = mapped_column(JSONB, default=list)
    # ``pinned`` | ``legacy`` | ``memory`` (agent ``container_isolation::Persistence``).
    persistence: Mapped[str | None] = mapped_column(String(16))
    dropped_egress: Mapped[int | None] = mapped_column(BigInteger)
    dropped_ingress: Mapped[int | None] = mapped_column(BigInteger)
    # The agent's ``enforced``: false = the registry says isolate but the attachment is not in the kernel now
    # (reapplying, or the container restarting). ``waiting_since``: the container's cgroup vanished then and the sensor
    # waits for the same id to come back to isolate it again.
    enforced: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    waiting_since: Mapped[datetime | None]
    last_action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    prior_state: Mapped[str | None] = mapped_column(String(24))
    changed_at: Mapped[datetime] = mapped_column(default=utc_now)
    # Why the last isolation ended: ``expired`` | ``container_gone`` | ``released``. NULL while isolated.
    ended_reason: Mapped[str | None] = mapped_column(String(24))
    # The last status that listed this container as isolated.
    reported_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class ActionEvent(Base):
    __tablename__ = "action_event"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("action.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    at: Mapped[datetime] = mapped_column(default=utc_now)
    from_state: Mapped[str | None] = mapped_column(String(16))
    to_state: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(128))
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)


class SshAuthFailure(Base):
    __tablename__ = "ssh_auth_failure"
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    source_ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(primary_key=True, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)


class FeedBatch(Base):
    """Ledger of accepted telemetry batches, the idempotency key of the feed endpoint."""

    __tablename__ = "feed_batch"
    __table_args__ = (UniqueConstraint("device_id", "batch_id", "body_sha256", name="uq_feed_batch"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    batch_id: Mapped[int] = mapped_column(BigInteger)
    body_sha256: Mapped[str] = mapped_column(String(64))
    items: Mapped[int] = mapped_column(Integer)
    uncompressed_bytes: Mapped[int] = mapped_column(Integer)
    received_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)


class FeedBatchAttempt(Base):
    """A batch not accepted yet (Fase 0, F2/F3): when the gateway first saw it and how many attempts failed.

    ``first_received_at`` is the receive time every attempt of the batch uses, so a row whose agent clock is off (its
    ``observed_at`` clamped to the receive time, a sort key column) gets the same key on every attempt. ``attempts``
    counts the failures that are not a storage outage (``openedr.gateway.failures``): at ``feed_poison_max_attempts``
    the batch is quarantined. The row goes away when the batch is accepted or quarantined."""

    __tablename__ = "feed_batch_attempt"
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    batch_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    body_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    first_received_at: Mapped[datetime] = mapped_column()
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(512))
    last_attempt_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)


class FeedQuarantine(Base):
    """A batch the gateway acknowledged (2xx) without completing it, so that it cannot block the agent's queue
    (Fase 0, F3). The body is kept as received (compressed) for a replay once the cause is fixed. ``reason``:
    ``deterministic`` (the batch itself fails, quarantined at once) or ``attempts`` (``feed_poison_max_attempts``
    failures). ``stage``: ``clickhouse`` (the rows may be missing from the data lake) or ``postgres`` (the rows are
    in the data lake; alerts, logins, action results of the batch were not applied)."""

    __tablename__ = "feed_quarantine"
    __table_args__ = (UniqueConstraint("device_id", "batch_id", "body_sha256", name="uq_feed_quarantine"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    batch_id: Mapped[int] = mapped_column(BigInteger)
    body_sha256: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(16))
    stage: Mapped[str] = mapped_column(String(16))
    error: Mapped[str] = mapped_column(String(512))
    attempts: Mapped[int] = mapped_column(Integer)
    content_encoding: Mapped[str | None] = mapped_column(String(16))
    body: Mapped[bytes] = mapped_column(LargeBinary)
    quarantined_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)


class AuditEvent(Base):
    """Append-only, hash-chained audit trail (see openedr.audit)."""

    __tablename__ = "audit_event"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tenant.id"), index=True)
    at: Mapped[datetime] = mapped_column(default=utc_now, index=True)
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str | None] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(16))
    ip: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
    # One hash chain per tenant ("platform" for platform-wide events); NULL = the single global chain
    # written before chains were split (still verified as one chain).
    chain_key: Mapped[str | None] = mapped_column(String(40))

    __table_args__ = (Index("ix_audit_event_chain", "chain_key", "id"),)


# ----------------------------------------------------------------------------- policy (round 2; types: 0012)

POLICY_TYPES = (
    "threat_protection",
    "data_collection",
    "exclusions",
    "isolation",
    "file_integrity",
    # Políticas de controle (migração 0070, docs/features/politicas-de-controle.md).
    "device_control",
    "firewall",
    "disk_encryption",
    # Bloqueio de rede por IOC (migração 0074, contrato do agente bloqueio-rede.md).
    "network_block",
)
TARGET_TYPES = ("all", "device", "group", "tag")


class Policy(Base):
    """A named configuration of one user-facing type (``policy/types.py``) for one kind of device
    (``device_type``: ``server`` or ``workstation``, separate policies per kind of device), compiled into the
    agent's chunk kinds (POLICY_PROTOCOL.md §6). Per tenant, type and device type: an ordered list
    (``priority`` 1 = top, first match wins) and one base policy (``is_base``) that always applies last
    (migration 0042)."""

    __tablename__ = "policy"
    __table_args__ = (
        CheckConstraint(
            "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity',"
            "'device_control','firewall','disk_encryption','network_block')",
            name="ck_policy_type",
        ),
        CheckConstraint("device_type in ('server','workstation')", name="ck_policy_device_type"),
        UniqueConstraint("tenant_id", "name", name="uq_policy_tenant_name"),
        Index("uq_policy_base", "tenant_id", "type", "device_type", unique=True, postgresql_where=text("is_base")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    type: Mapped[str] = mapped_column(String(32))
    device_type: Mapped[str] = mapped_column(String(16), default="server", server_default="server")
    description: Mapped[str | None] = mapped_column(Text)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_base: Mapped[bool] = mapped_column(Boolean, default=False)
    published_version: Mapped[int | None] = mapped_column(Integer)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)
    # Who made the last change (settings, publication, targets, order, state); NULL = the platform.
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    archived_at: Mapped[datetime | None]


class PolicyVersion(Base):
    """Immutable content of a policy. Publishing points ``policy.published_version`` at one of these.

    ``publish_requested_by`` is who published (or asked to publish). Optional four eyes (R4-02, tenant setting
    ``policy_settings.require_second_approval``, off by default since migration 0042): a risky version then waits
    in ``pending_approval`` for an approver independent of the author (``created_by``) and of the publisher, and a
    rejected version is never published again (a new version is needed)."""

    __tablename__ = "policy_version"
    __table_args__ = (
        UniqueConstraint("policy_id", "version", name="uq_policy_version"),
        CheckConstraint(
            "state in ('draft','pending_approval','published','superseded','rejected')", name="ck_policy_version_state"
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    state: Mapped[str] = mapped_column(String(20), default="draft")
    note: Mapped[str] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    publish_requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    publish_requested_at: Mapped[datetime | None]
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    published_at: Mapped[datetime | None]
    rejected_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    rejected_at: Mapped[datetime | None]
    reject_reason: Mapped[str | None] = mapped_column(Text)


class PolicyAssignment(Base):
    """A target of a policy: ``all``, a ``device`` id, a ``group`` name or a ``tag`` (``key`` or
    ``key:value``). A policy applies to a device when any of its targets matches."""

    __tablename__ = "policy_assignment"
    __table_args__ = (
        CheckConstraint("scope in ('all','device','group','tag')", name="ck_policy_assignment_scope"),
        UniqueConstraint("policy_id", "scope", "target", name="uq_policy_assignment"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy.id", ondelete="CASCADE"), index=True)
    scope: Mapped[str] = mapped_column(String(8))
    target: Mapped[str] = mapped_column(String(200), default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class DeviceGroup(Base):
    """A device group (migration 0042), the target of policies.

    ``static``: membership is managed in the console and stored in ``device.group_name`` (one static group per
    device; the same name the release rings and Live Discover use). ``dynamic``: membership is
    computed from ``rule`` (``os``, ``device_type``, ``hostname`` glob, ``tag``; every condition present must
    hold), so a device can be in several dynamic groups. ``policy_assignment`` rows of scope ``group`` name the
    group."""

    __tablename__ = "device_group"
    __table_args__ = (
        CheckConstraint("kind in ('static','dynamic')", name="ck_device_group_kind"),
        UniqueConstraint("tenant_id", "name", name="uq_device_group_tenant_name"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(8), default="static")
    rule: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)


class PolicySettings(Base):
    """Per-tenant policy management settings (migration 0042). No row = the defaults."""

    __tablename__ = "policy_settings"
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), primary_key=True)
    # Off (default): the role decides; one administrator creates, edits and publishes. On (regulated customers):
    # publishing a risky version (R4-02), the sensitive response actions and a reputation allow entry wait for a
    # second, independent administrator (openedr/second_approval.py; the signer reads it too, migration 0065).
    require_second_approval: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # Migration 0067: every write of a service account (API v1) is refused while on (423 ``automation_paused``).
    automation_paused: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)


class PolicyChunk(Base):
    """Content-addressed chunk store (``GET /policy/chunks/{sha256}``)."""

    __tablename__ = "policy_chunk"
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    size: Mapped[int] = mapped_column(Integer)
    content: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class DevicePolicy(Base):
    """The manifest each device must run. The API writes ``pending`` rows; only the signer signs them."""

    __tablename__ = "device_policy"
    __table_args__ = (CheckConstraint("status in ('pending','signed','failed')", name="ck_device_policy_status"),)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    status: Mapped[str] = mapped_column(String(8), default="pending", index=True)
    chunks: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    desired_hash: Mapped[str] = mapped_column(String(64))
    seq: Mapped[int | None] = mapped_column(BigInteger)
    rev: Mapped[str | None] = mapped_column(String(64))
    not_before: Mapped[int | None] = mapped_column(BigInteger)
    not_after: Mapped[int | None] = mapped_column(BigInteger)
    document: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    key_id: Mapped[str | None] = mapped_column(String(128))
    error: Mapped[str | None] = mapped_column(Text)
    requested_at: Mapped[datetime] = mapped_column(default=utc_now)
    signed_at: Mapped[datetime | None]


# ----------------------------------------------------------------------------- updates (round 2)


class UpdatePackage(Base):
    """An SDD3 package produced by the agent build pipeline (authenticity: its own X.509 signature)."""

    __tablename__ = "update_package"
    __table_args__ = (
        CheckConstraint("kind in ('product','supplement')", name="ck_update_package_kind"),
        UniqueConstraint("name", "sequence", name="uq_update_package_sequence"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(64))
    sequence: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(512), unique=True)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    uploaded_at: Mapped[datetime] = mapped_column(default=utc_now)


class UpdateCatalog(Base):
    """A SUS catalog. Only the signer fills the signature fields.

    ``scope`` (migration 0016): ``sdd3`` is the administrators' catalog of uploaded SDD3 packages,
    served at /sus/catalog.json; ``agent:<arch>:<ring>`` (migration 0023) is the per-architecture and
    per-ring catalog the platform builds from the ring's release and the AV content packs
    (openedr/agent_updates.py), served at /sus/agent/<arch>/<ring>/catalog.json (the default ring's also at
    /sus/agent/<arch>/catalog.json). One active row per scope."""

    __tablename__ = "update_catalog"
    __table_args__ = (
        CheckConstraint("status in ('pending','signed','failed')", name="ck_update_catalog_status"),
        CheckConstraint(
            "scope = 'sdd3' OR scope ~ '^agent:(x86_64|aarch64|windows-x86_64):[a-z0-9][a-z0-9_-]{0,31}$'",
            name="ck_update_catalog_scope",
        ),
        # The platform's own catalogs: one active row per architecture, enforced here. The SDD3 catalog keeps
        # its publish-time rule (the API deactivates the previous one under a lock).
        Index(
            "uq_update_catalog_active_agent_scope",
            "scope",
            unique=True,
            postgresql_where=text("active AND scope <> 'sdd3'"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    scope: Mapped[str] = mapped_column(String(64), default="sdd3", server_default="sdd3")
    body: Mapped[bytes] = mapped_column(LargeBinary)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(8), default="pending", index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    iat: Mapped[int | None] = mapped_column(BigInteger)
    exp: Mapped[int | None] = mapped_column(BigInteger)
    kid: Mapped[str | None] = mapped_column(String(64))
    signature_header: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    signed_at: Mapped[datetime | None]


class AvContentPack(Base):
    """A vendor AV content pack (``.savc``, agent 19_av_content) imported from a signed ``release.json``
    asset of kind ``av_content`` (migration 0016, openedr/av_content.py). Platform-wide, like the agent
    releases. The file is ``<package dir>/av-content/<sha256>.savc``; it is stored only after its size
    and SHA-256 matched the signed ``release.json`` and its header named the same channel, sequence and
    ``min_engine``. ``withdrawn_at`` is set when it is pruned (only the newest ``KEEP`` per channel stay)
    or withdrawn by a platform administrator; a withdrawn pack is never listed, served or imported again."""

    __tablename__ = "av_content_pack"
    __table_args__ = (
        CheckConstraint("sequence > 0", name="ck_av_content_pack_sequence"),
        CheckConstraint("min_engine >= 0", name="ck_av_content_pack_min_engine"),
        CheckConstraint("size > 0", name="ck_av_content_pack_size"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_av_content_pack_sha256"),
        CheckConstraint("source in ('github','index')", name="ck_av_content_pack_source"),
        UniqueConstraint("channel", "sequence", name="uq_av_content_pack_channel_sequence"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    channel: Mapped[str] = mapped_column(String(32))  # content channel: signatures, hashes, reputation, model
    sequence: Mapped[int] = mapped_column(BigInteger)
    version: Mapped[str] = mapped_column(String(64))  # the pack manifest's version
    min_engine: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    size: Mapped[int] = mapped_column(BigInteger)
    release_version: Mapped[str] = mapped_column(String(64))  # the release.json that listed it
    source: Mapped[str] = mapped_column(String(16))
    source_ref: Mapped[str | None] = mapped_column(String(512))
    imported_at: Mapped[datetime] = mapped_column(default=utc_now)
    withdrawn_at: Mapped[datetime | None]


class DeviceUpdateStatus(Base):
    """What a device last reported about its own updates: the ``<update>`` element of computerStatus
    (agent contract §8.6, migration 0016). One row per device, replaced on every report that carries it.
    NULL (or an empty ``content``) = the agent reported it as unknown or never."""

    __tablename__ = "device_update_status"
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    installed_version: Mapped[str | None] = mapped_column(String(64), index=True)  # agentVersion
    # The version before the last change and when the platform saw it change (migration 0055): what vouches for the
    # agent's own update stops (alerts.confirm_authorization / confirm_update_stops).
    previous_version: Mapped[str | None] = mapped_column(String(64))
    version_changed_at: Mapped[datetime | None]
    pending_version: Mapped[str | None] = mapped_column(String(64))  # pendingVersion
    content_sequence: Mapped[int | None] = mapped_column(BigInteger)  # contentSequence (signatures)
    content: Mapped[dict[str, Any]] = mapped_column(default=dict)  # content: {"signatures": 42, ...}
    last_check_at: Mapped[datetime | None]  # lastCheck
    last_result: Mapped[str | None] = mapped_column(String(64))  # ok | no_change | failed:<code>
    last_error: Mapped[str | None] = mapped_column(String(64))  # lastError
    last_error_at: Mapped[datetime | None]  # lastErrorAt
    # Onda 4 (migration 0021): productDeferred (window | paused | scheduled) and updateNow (pending | done |
    # coalesced | paused | expired); NULL from an agent that does not send them.
    product_deferred: Mapped[str | None] = mapped_column(String(16))
    update_now: Mapped[str | None] = mapped_column(String(16))
    # Onda 4 round 2 (migration 0023, contract §8.6/§16): the ring whose catalog the agent last read; NULL = the
    # ring-less URL (the default ring) or an agent that does not send it.
    ring: Mapped[str | None] = mapped_column(String(32))
    reported_at: Mapped[datetime] = mapped_column(default=utc_now)


class PlatformKeyAck(Base):
    """A platform administrator's confirmation that the signer keys (``deploy/.env``) and the DR backup
    are stored offline, for one set of key fingerprints (migration 0016). The console shows its banner
    until a row covers the current set; a rotation (new fingerprints) brings the banner back."""

    __tablename__ = "platform_key_ack"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    key_set: Mapped[str] = mapped_column(String(64), index=True)  # sha256 of the sorted fingerprints
    keys: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)  # [{purpose, role, key_id, fingerprint}]
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    acknowledged_at: Mapped[datetime] = mapped_column(default=utc_now)


class PlatformLicense(Base):
    """The installation's SEGARK license (single row id 1, migration 0041; openedr/licensing.py).

    ``token`` is the EdDSA license JWT as pasted in the console: the release importer and the intel exporter
    use it as their bearer when ``deploy/.env`` sets none. The API never returns it (only kid, jti and a
    fingerprint). ``over_limit_since`` remembers the current crossing of the seat limit, so the audit trail
    gets one event per crossing (``license.over_limit`` / ``license.within_limit``), not one per request.
    The row exists without a token too (free tier: the crossing state still applies)."""

    __tablename__ = "platform_license"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_platform_license_singleton"),
        CheckConstraint("seat_mode in ('observe','enforce')", name="ck_platform_license_seat_mode"),
        CheckConstraint("seat_cohort in ('legacy','new')", name="ck_platform_license_seat_cohort"),
    )
    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1)
    token: Mapped[str | None] = mapped_column(Text)
    kid: Mapped[str | None] = mapped_column(String(64))
    jti: Mapped[str | None] = mapped_column(String(128))
    subject: Mapped[str | None] = mapped_column(String(255))
    installed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    installed_at: Mapped[datetime | None]
    over_limit_since: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    # Migration 0046 (openedr/seats.py): the seat-admission switch and its local counters. ``seat_mode`` observe
    # computes and audits what WOULD be refused and refuses nothing (the default of the release that introduced
    # it); enforce refuses the enrollment of a NEW identity (never touches an enrolled agent). ``seat_enforce_from``
    # turns observe into enforce at that moment (the cohort's observation window). ``seat_cohort``/baseline are
    # written once by the migration: ``legacy`` = the installation already had devices when it was upgraded.
    seat_mode: Mapped[str] = mapped_column(String(8), default="enforce", server_default="enforce")
    seat_cohort: Mapped[str] = mapped_column(String(8), default="new", server_default="new")
    seat_enforce_from: Mapped[datetime | None]
    seat_baseline_devices: Mapped[int | None] = mapped_column(Integer)
    seat_baseline_at: Mapped[datetime | None]
    seat_observed_total: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    seat_observed_last_at: Mapped[datetime | None]
    seat_refused_total: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    seat_refused_last_at: Mapped[datetime | None]
    # Migration 0047 (docs/licensing-contract-v2.md §3): the installation identity. ``install_id`` (UUID v4) and the
    # Ed25519 public key are generated once; the private half is sealed (AES-256-GCM, ``openedr/install_identity.py``)
    # and never leaves the platform. ``trusted_keys``: public keys a verified bundle ADDED to the keyring
    # (maintenance purpose only, ``{kid: PEM}``).
    install_id: Mapped[uuid.UUID | None]
    install_pubkey: Mapped[str | None] = mapped_column(String(64))
    install_key_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    install_created_at: Mapped[datetime | None]
    trusted_keys: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    # Maintenance credential (contract §4), stored like the license token: a bearer for the release tracks in its
    # scope when the commercial license no longer authorizes the import. It grants no seats.
    maintenance_token: Mapped[str | None] = mapped_column(Text)
    maintenance_kid: Mapped[str | None] = mapped_column(String(64))
    maintenance_jti: Mapped[str | None] = mapped_column(String(128))
    maintenance_expires_at: Mapped[datetime | None]
    maintenance_published_until: Mapped[datetime | None]
    maintenance_installed_at: Mapped[datetime | None]
    # Usage report (contract §6): the last sequence number handed out and the end of the last period.
    usage_seq: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    usage_last_end: Mapped[datetime | None]
    usage_refusals_mark: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")

    # Migration 0087. Only the outstanding automatic report can be sent. Reports
    # generated by hand are never taken from history by the worker.
    sync_enabled: Mapped[bool | None]
    sync_next_at: Mapped[datetime | None]
    sync_validated_at: Mapped[datetime | None]
    sync_sent_at: Mapped[datetime | None]
    sync_lease: Mapped[uuid.UUID | None]
    sync_pending_seq: Mapped[int | None]
    sync_error: Mapped[str | None] = mapped_column(String(32))
    sync_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class LicenseRevision(Base):
    """Highest ``rev`` imported per (customer ``sub``, installation ``inst``; '' when unbound), migration 0047: a
    license with a smaller ``rev`` is refused at import (``stale_revision``). Survives removing the license."""

    __tablename__ = "license_revision"
    sub: Mapped[str] = mapped_column(String(255), primary_key=True)
    inst: Mapped[str] = mapped_column(String(36), primary_key=True, default="")
    rev: Mapped[int] = mapped_column(Integer)
    jti: Mapped[str | None] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class UsageReport(Base):
    """A usage report this installation generated (contract §6): the signed document, kept so it can be downloaded
    again. Only the document queued by an enabled license sync job may be sent automatically."""

    __tablename__ = "usage_report"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    period_start: Mapped[datetime]
    period_end: Mapped[datetime]
    document: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


# ------------------------------------------------------------------------------ alerts

ALERT_SEVERITIES = ("critical", "high", "medium", "low", "informational", "unknown")
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "unknown": 0}


class AlertStatus(StrEnum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


CLOSED_ALERT_STATUSES = {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE}


class Alert(Base):
    """One alert per agent alert (``detections.alert_id``) or AV event (``av_events.event_id``).

    Created by the agent-gateway in the same transaction that acknowledges the batch, so a
    redelivered batch never duplicates it (unique external id per device)."""

    __tablename__ = "alert"
    __table_args__ = (
        UniqueConstraint("tenant_id", "device_id", "source", "external_id", name="uq_alert_external"),
        # platform: raised by the platform itself (alerts.POSSIBLE_CLONE), migration 0020.
        CheckConstraint("source in ('detection','av','platform','policy')", name="ck_alert_source"),
        CheckConstraint("status in ('new','in_progress','resolved','false_positive')", name="ck_alert_status"),
        CheckConstraint(
            "severity in ('critical','high','medium','low','informational','unknown')", name="ck_alert_severity"
        ),
        Index("ix_alert_tenant_status_seen", "tenant_id", "status", "last_seen"),
        Index("ix_alert_tenant_seen", "tenant_id", "last_seen"),
        Index("ix_alert_tenant_updated", "tenant_id", "updated_at", "id"),
        # Fleet verdicts and the console's hash history look alerts up by file hash (migration 0015).
        Index(
            "ix_alert_tenant_sha256",
            "tenant_id",
            text("(summary->>'sha256')"),
            postgresql_where=text("(summary->>'sha256') <> ''"),
        ),
        # The trash and the purge (openedr/deletion.py, migration 0061).
        Index("ix_alert_deleted", "deleted_at", postgresql_where=text("deleted_at IS NOT NULL")),
        Index("ix_alert_left_case", "left_case_id", postgresql_where=text("left_case_id IS NOT NULL")),
        Index(
            "ix_alert_uncased_recent",
            "device_id",
            "created_at",
            postgresql_where=text("case_id IS NULL AND deleted_at IS NULL"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("investigation_case.id", ondelete="SET NULL"), index=True
    )
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(160))
    group_key: Mapped[str] = mapped_column(String(200), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    severity_rank: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    policy_id: Mapped[str] = mapped_column(String(160), default="")
    mitre: Mapped[list[str]] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(16), default=AlertStatus.NEW.value)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    resolution: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    raw: Mapped[dict[str, Any]] = mapped_column(default=dict)
    event_id: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime]
    first_seen: Mapped[datetime] = mapped_column(default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(default=utc_now)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    closed_at: Mapped[datetime | None]
    closed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    # An analyst took it out of a case (DELETE /cases/{id}/alerts/{alert}, migration 0068): the automatic correlation
    # never links it again (openedr/auto_cases.py); linking it by hand still works.
    case_unlinked_at: Mapped[datetime | None]
    # Logical delete (migration 0061): hidden from every ORM read (module docstring). A redelivery of the same
    # external id stays deduplicated by ``uq_alert_external`` and stays deleted.
    deleted_at: Mapped[datetime | None]
    deleted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    delete_reason: Mapped[str | None] = mapped_column(Text)
    # The case this detection left when it, or its case, was deleted (migration 0062): a restore links it back while
    # it is still free. Cleared when it joins a case.
    left_case_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("investigation_case.id", ondelete="SET NULL"), nullable=True
    )


HASH_LISTS = ("block", "allow")
HASH_ENTRY_STATES = ("active", "pending_approval", "rejected", "removed")
LIVE_HASH_STATES = ("active", "pending_approval")
# Where an allow entry applies (migration 0077): the whole tenant, one device group (``scope_target`` = its name) or one
# device (``scope_target`` = its id). Block entries are always ``tenant``.
HASH_SCOPES = ("tenant", "group", "device")


class HashListEntry(Base):
    """An administrator's verdict on one file hash (docs/features/reputation.md, migration 0015).

    ``block`` entries (score 0-19, "Blocked by Administrator") are active at once and reach agents in
    the ``av_blocklist`` chunk and the cloud lookup. ``allow`` entries (score 70-100) blind the engine on
    every host, so they wait in ``pending_approval`` until an independent administrator approves them
    (four eyes, as ``allowlists.sha256_allow``); they reach agents only through the cloud lookup. At most
    one live entry (active or pending) per tenant and hash, so a hash is never in both lists.

    "Restaurar e permitir" (docs/features/quarentena.md, migration 0077) adds an allow entry with ``policy_allow``: it
    also travels in the signed ``allowlists.sha256_allow`` of every device its ``scope`` covers (merged into the
    effective exclusions policy by the compiler), so the agent's vault rescan releases the file and no engine flags
    it again, cloud lookup on or off. ``quarantine_id``/``source_device_id`` say which quarantined file it came from."""

    __tablename__ = "hash_list_entry"
    __table_args__ = (
        CheckConstraint("list in ('block','allow')", name="ck_hash_list_entry_list"),
        CheckConstraint("state in ('active','pending_approval','rejected','removed')", name="ck_hash_list_entry_state"),
        CheckConstraint(
            "(list = 'block' AND score BETWEEN 0 AND 19) OR (list = 'allow' AND score BETWEEN 70 AND 100)",
            name="ck_hash_list_entry_score",
        ),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_hash_list_entry_sha256"),
        CheckConstraint("scope in ('tenant','group','device')", name="ck_hash_list_entry_scope"),
        CheckConstraint("(scope = 'tenant') = (scope_target IS NULL)", name="ck_hash_list_entry_scope_target"),
        CheckConstraint(
            "list = 'allow' OR (scope = 'tenant' AND NOT policy_allow)", name="ck_hash_list_entry_block_tenant"
        ),
        Index(
            "uq_hash_list_entry_live",
            "tenant_id",
            "sha256",
            unique=True,
            postgresql_where=text("state IN ('active','pending_approval')"),
        ),
        Index("ix_hash_list_entry_tenant_sha256", "tenant_id", "sha256"),
        Index("ix_hash_list_entry_tenant_state", "tenant_id", "state", "list", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    sha256: Mapped[str] = mapped_column(String(64))
    list: Mapped[str] = mapped_column(String(8))
    score: Mapped[int] = mapped_column(SmallInteger)
    name: Mapped[str | None] = mapped_column(String(128))
    comment: Mapped[str] = mapped_column(String(256))
    state: Mapped[str] = mapped_column(String(20))
    expires_at: Mapped[datetime | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None]
    rejected_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    rejected_at: Mapped[datetime | None]
    reject_reason: Mapped[str | None] = mapped_column(Text)
    removed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    removed_at: Mapped[datetime | None]
    # Migration 0076 ("Restaurar e permitir"): scope, signed delivery and the quarantined file it came from.
    scope: Mapped[str] = mapped_column(String(8), default="tenant", server_default="tenant")
    scope_target: Mapped[str | None] = mapped_column(String(128))
    policy_allow: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    quarantine_id: Mapped[str | None] = mapped_column(String(128))
    source_device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))


AV_SUPPRESSION_KINDS = ("rule", "hash")
AV_SUPPRESSION_SOURCES = ("manual", "auto_rollback")


class AvSuppression(Base):
    """One entry of the AV kill-switch (K3, agent docs/contratos/canais-conteudo-av.md §7, migration 0035): a rule
    id or a file SHA-256 whose detections the engine drops, without a new content pack. ``tenant_id`` NULL = every
    tenant (a platform administrator, or the content auto-rollback). Compiled per device into the ``av_suppress``
    chunk (only for agents that announce it). ``removed_at`` set = no longer sent (kept for the audit trail)."""

    __tablename__ = "av_suppression"
    __table_args__ = (
        CheckConstraint("kind in ('rule','hash')", name="ck_av_suppression_kind"),
        CheckConstraint("source in ('manual','auto_rollback')", name="ck_av_suppression_source"),
        CheckConstraint(
            "(kind = 'hash' AND value ~ '^[0-9a-f]{64}$') OR (kind = 'rule' AND value ~ '^[A-Za-z0-9_.:-]{1,160}$')",
            name="ck_av_suppression_value",
        ),
        Index(
            "uq_av_suppression_live",
            text("coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            "kind",
            "value",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))
    value: Mapped[str] = mapped_column(String(160))
    reason: Mapped[str] = mapped_column(String(256), default="")
    source: Mapped[str] = mapped_column(String(16), default="manual")
    pack_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("av_content_pack.id", ondelete="SET NULL"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    removed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    removed_at: Mapped[datetime | None]


class DetectionException(Base):
    """A known-benign detection, closed as it arrives (docs/features/detection-exceptions.md, migration 0056).

    One rule (``policy_id``), optionally narrowed to a process path and/or a file path (exact or a ``*`` prefix), the
    parent's or any ancestor's path (same format) and a command-line pattern (``*`` wildcards; migration 0076), for
    one device, one static group or the whole tenant (both NULL), until ``expires_at``. Matching alerts are stored
    already closed as ``false_positive`` (``openedr.detection_exceptions.apply``): nothing is dropped and the agent is
    not told. Never for the agent's own ``SENSOR-*`` alerts. ``removed_at`` set = no longer applied (kept for audit)."""

    __tablename__ = "detection_exception"
    __table_args__ = (
        CheckConstraint("NOT (device_id IS NOT NULL AND group_name IS NOT NULL)", name="ck_detection_exception_scope"),
        CheckConstraint("upper(policy_id) NOT LIKE 'SENSOR-%'", name="ck_detection_exception_not_self_protection"),
        CheckConstraint(
            "process_path IS NOT NULL OR file_path IS NOT NULL OR parent_path IS NOT NULL OR ancestor_path IS NOT NULL "
            "OR cmdline_pattern IS NOT NULL OR device_id IS NOT NULL OR group_name IS NOT NULL",
            name="ck_detection_exception_narrowed",
        ),
        Index("ix_detection_exception_live", "tenant_id", "policy_id", postgresql_where=text("removed_at IS NULL")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    reason: Mapped[str] = mapped_column(String(500))
    policy_id: Mapped[str] = mapped_column(String(160))
    process_path: Mapped[str | None] = mapped_column(String(1024))
    file_path: Mapped[str | None] = mapped_column(String(1024))
    parent_path: Mapped[str | None] = mapped_column(String(1024))
    ancestor_path: Mapped[str | None] = mapped_column(String(1024))
    cmdline_pattern: Mapped[str | None] = mapped_column(String(512))
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    group_name: Mapped[str | None] = mapped_column(String(128))
    source_alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime]
    hits: Mapped[int] = mapped_column(BigInteger, default=0)
    last_hit_at: Mapped[datetime | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    removed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    removed_at: Mapped[datetime | None]


class AlertNote(Base):
    __tablename__ = "alert_note"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alert.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class AlertHistory(Base):
    __tablename__ = "alert_history"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alert.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    actor: Mapped[str] = mapped_column(String(80))
    change: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


DEVICE_ACTIVITY_KINDS = ("install_window", "authorized_stop")


class DeviceActivity(Base):
    """The agent's own lifecycle notices, kept as the device's activity instead of alerts (openedr/device_activity.py,
    migration 0078; docs/features/atividade-do-agente.md): the authorized install window opened or closed, and a stop of
    the agent the platform confirmed as its own (a published update or a maintenance window it signed). One row per
    agent event: ``(tenant, device, source, external_id)`` is unique, the same key the alert would have had, so a
    redelivered batch never doubles it. ``alert_id``: the alert it came from (one stored before migration 0078, or a
    stop confirmed only after it was stored), kept resolved for its history. Never updated after it is written."""

    __tablename__ = "device_activity"
    __table_args__ = (
        UniqueConstraint("tenant_id", "device_id", "source", "external_id", name="uq_device_activity_external"),
        CheckConstraint("kind in ('install_window','authorized_stop')", name="ck_device_activity_kind"),
        Index("ix_device_activity_device_observed", "device_id", "observed_at", "id"),
        Index("ix_device_activity_tenant_created", "tenant_id", "created_at", "id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(160))
    policy_id: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(300))
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    event_id: Mapped[str] = mapped_column(String(64))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert.id", ondelete="SET NULL"))
    observed_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiContainmentOrder(Base):
    """Contenção da instância de um agente de IA (fase 2B; openedr/ai_containment.py, migration 0079; contrato do agente
    resposta-remota.md §2.1.1 e plano §12.1). Uma ordem nasce de uma detecção comportamental com ``ai_instance`` e
    passa por cinco etapas, cada uma com a sua prova:

    * preparar: ``plan_action_id``, o ``KillProcess`` com ``dryRun`` (o plano que o agente devolve);
    * autorizar: ``approved_by`` é um segundo operador independente de ``requested_by`` (quatro olhos), sobre o mesmo
      alvo e o mesmo plano (``plan_digest``), dentro da validade do plano; a autorização vale até
      ``approval_expires_at``;
    * executar e confirmar: ``exec_action_id``, a mesma ordem sem ``dryRun`` com ``expectExe`` = a imagem da raiz no
      plano; o recibo (``confirmed`` por processo) fica no resultado da ação;
    * recuperar: repetir a ordem (``attempts``) para o que sobreviveu, enquanto a autorização vale.

    O ``id`` é o ``orderId`` que vai ao agente (no recibo e no ``response-audit.jsonl`` dele). O estado é derivado das
    ações e das datas (``ai_containment.order_state``), nunca guardado à parte."""

    __tablename__ = "ai_containment_order"
    __table_args__ = (
        CheckConstraint("detection_source in ('observation','alert')", name="ck_ai_containment_source"),
        Index("ix_ai_containment_tenant_created", "tenant_id", "created_at"),
        Index("ix_ai_containment_device_instance", "device_id", "instance"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    detection_id: Mapped[str] = mapped_column(String(32))
    detection_source: Mapped[str] = mapped_column(String(16))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert.id", ondelete="SET NULL"))
    rule_id: Mapped[str] = mapped_column(String(32))
    rule_title: Mapped[str] = mapped_column(String(128))
    instance: Mapped[str] = mapped_column(String(64))
    pid: Mapped[int] = mapped_column(BigInteger)
    start_time: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    plan_action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    plan_digest: Mapped[str | None] = mapped_column(String(64))
    expect_exe: Mapped[str | None] = mapped_column(Text)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None]
    approval_expires_at: Mapped[datetime | None]
    exec_action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    cancelled_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    cancelled_at: Mapped[datetime | None]


# --- identidade e SaaS dos agentes de IA (governança de IA, fase 3B; openedr/ai_identity/, migration 0081) -------
# Contrato: docs/features/identidade-agentes-ia.md. Somente leitura: os conectores inventariam, a plataforma avalia.
# Toda linha carrega o tenant; ``external_id`` é o id do objeto NO PROVEDOR (nunca o nome).

AI_CONNECTOR_KINDS = ("entra_id", "copilot_studio")
AI_CONNECTOR_MODES = ("live", "simulated")
AI_CREDENTIAL_PURPOSES = ("read", "response")
AI_APPROVAL_STATUSES = ("in_review", "approved", "prohibited")
AI_SUBJECT_KINDS = ("agent", "principal")


class AiConnector(Base):
    """Um conector de identidade ou de agentes de um tenant (contrato §4). ``cursor``: o cursor incremental por recurso
    (deltaLink do Graph, token de mudanças do Dataverse), gravado na MESMA transação dos dados que ele cobre.
    ``resources``: o resultado da última leitura de cada recurso (``complete``, ``partial``, ``forbidden``,
    ``throttled``, ``error``) com a hora; a saúde (``ok``, ``degraded``, ``no_permission``, ``delayed``, ``never``) é
    derivada dele e das datas (``openedr/ai_identity/health.py``), nunca guardada à parte."""

    __tablename__ = "ai_connector"
    __table_args__ = (
        CheckConstraint("kind in ('entra_id','copilot_studio')", name="ck_ai_connector_kind"),
        CheckConstraint("mode in ('live','simulated')", name="ck_ai_connector_mode"),
        UniqueConstraint("tenant_id", "name", name="uq_ai_connector_name"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(128))
    mode: Mapped[str] = mapped_column(String(16), default="live", server_default="live")
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    sync_interval_min: Mapped[int] = mapped_column(Integer, default=60, server_default="60")
    max_lag_min: Mapped[int] = mapped_column(Integer, default=1440, server_default="1440")
    dormancy_days: Mapped[int] = mapped_column(Integer, default=30, server_default="30")
    cursor: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    resources: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_error_code: Mapped[str | None] = mapped_column(String(64))
    last_error: Mapped[str | None] = mapped_column(String(512))
    sync_seq: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiConnectorCredential(Base):
    """O segredo de um conector, cifrado com a DEK do tenant (envelope de ``openedr/recovery_keys.py``; AAD = tenant,
    conector e finalidade). ``purpose = 'read'`` é a única aceita na 3B; ``response`` fica reservada à 3C, com outra
    credencial e outras permissões (contrato §7). O segredo nunca volta por API, log ou auditoria; ``hint`` são os 4
    últimos caracteres, para o administrador reconhecer qual está guardado."""

    __tablename__ = "ai_connector_credential"
    __table_args__ = (
        CheckConstraint("purpose in ('read','response')", name="ck_ai_connector_credential_purpose"),
        UniqueConstraint("connector_id", "purpose", name="uq_ai_connector_credential_purpose"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_connector.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(16))
    dek_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant_data_key.id"))
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    hint: Mapped[str] = mapped_column(String(8), default="", server_default="")
    expires_at: Mapped[datetime | None]
    set_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    set_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiPrincipal(Base):
    """Uma identidade não humana no provedor (service principal, identidade de agente, identidade gerenciada).
    ``owners``: os responsáveis com o estado de cada um (``active`` True/False/None = desconhecido);
    ``owners_status``: ``complete`` só quando a leitura dos responsáveis deste objeto deu certo. ``sign_in``: a
    última atividade de entrada (evidência da relação exercida), com a fonte e a hora da leitura."""

    __tablename__ = "ai_principal"
    __table_args__ = (
        UniqueConstraint("connector_id", "external_id", name="uq_ai_principal_external"),
        Index("ix_ai_principal_tenant_app", "tenant_id", "app_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_connector.id", ondelete="CASCADE"))
    external_id: Mapped[str] = mapped_column(String(64))
    app_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    display_name: Mapped[str] = mapped_column(String(256), default="", server_default="")
    principal_type: Mapped[str] = mapped_column(String(32))
    account_enabled: Mapped[bool | None] = mapped_column(Boolean)
    publisher_tenant: Mapped[str] = mapped_column(String(64), default="", server_default="")
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")
    provider_created_at: Mapped[datetime | None]
    owners: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    owners_status: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")
    owners_observed_at: Mapped[datetime | None]
    sign_in: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    # a leitura das concessões DESTA identidade: ``complete`` só quando as duas listas vieram inteiras
    grants_status: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")
    grants_observed_at: Mapped[datetime | None]
    digest: Mapped[str] = mapped_column(String(64), default="", server_default="")
    first_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    removed_at: Mapped[datetime | None]


class AiAgent(Base):
    """Um agente lógico numa plataforma de agentes (Copilot Studio: uma linha da tabela ``bot`` de um ambiente).
    ``configured``: o que a configuração declara (tópicos com ação, conectores, fontes de conhecimento);
    ``connections``: as conexões que ele usa e com que credencial (``maker`` = a do autor, herdada; ``user`` = a de
    quem conversa); ``run_as``: as identidades de execução por vínculo verificável (``app_id`` exato), nunca por nome;
    ``usage``: a última execução confirmada com a fonte, a cobertura e a hora da leitura."""

    __tablename__ = "ai_agent"
    __table_args__ = (UniqueConstraint("connector_id", "external_id", name="uq_ai_agent_external"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_connector.id", ondelete="CASCADE"))
    external_id: Mapped[str] = mapped_column(String(64))
    environment: Mapped[str] = mapped_column(String(256), default="", server_default="")
    name: Mapped[str] = mapped_column(String(256), default="", server_default="")
    schema_name: Mapped[str] = mapped_column(String(256), default="", server_default="")
    state: Mapped[str] = mapped_column(String(32), default="", server_default="")
    published_at: Mapped[datetime | None]
    auth_mode: Mapped[str] = mapped_column(String(32), default="", server_default="")
    owners: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    owners_status: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")
    owners_observed_at: Mapped[datetime | None]
    configured: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    connections: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    run_as: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    # vínculos confirmados por analista (``principal_id``, ``evidence``, ``by``, ``at``): a sincronização não os toca
    run_as_confirmed: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    # referências do provedor para as leituras incrementais (dono e conexão do agente), sem segredo
    refs: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    usage: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    provider_created_at: Mapped[datetime | None]
    provider_modified_at: Mapped[datetime | None]
    digest: Mapped[str] = mapped_column(String(64), default="", server_default="")
    first_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    removed_at: Mapped[datetime | None]


class AiGrant(Base):
    """Uma concessão lida no provedor: papel de aplicativo (permissão de aplicativo), consentimento delegado (um
    escopo por linha) ou o uso de uma conexão. ``subject_external_id``: o objeto do provedor que recebeu a concessão.
    Idempotente por (conector, tipo, id externo, permissão)."""

    __tablename__ = "ai_grant"
    __table_args__ = (
        CheckConstraint("kind in ('app_role','delegated','connection')", name="ck_ai_grant_kind"),
        UniqueConstraint("connector_id", "kind", "external_id", "permission", name="uq_ai_grant_external"),
        Index("ix_ai_grant_subject", "tenant_id", "subject_external_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_connector.id", ondelete="CASCADE"))
    subject_external_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(128))
    resource_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    resource_name: Mapped[str] = mapped_column(String(256), default="", server_default="")
    permission: Mapped[str] = mapped_column(String(256))
    consent_type: Mapped[str | None] = mapped_column(String(32))
    on_behalf_of: Mapped[str | None] = mapped_column(String(64))
    granted_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    observed_at: Mapped[datetime] = mapped_column(default=utc_now)
    removed_at: Mapped[datetime | None]


class AiApproval(Base):
    """A decisão de governança sobre um agente ou uma identidade: em análise, aprovada (com as permissões que a
    política aprovada admite) ou proibida. Sem linha = desconhecida (nunca analisada)."""

    __tablename__ = "ai_approval"
    __table_args__ = (
        CheckConstraint("status in ('in_review','approved','prohibited')", name="ck_ai_approval_status"),
        CheckConstraint("subject_kind in ('agent','principal')", name="ck_ai_approval_subject"),
        UniqueConstraint("tenant_id", "subject_kind", "subject_id", name="uq_ai_approval_subject"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    subject_kind: Mapped[str] = mapped_column(String(16))
    subject_id: Mapped[uuid.UUID]
    status: Mapped[str] = mapped_column(String(16))
    allowed: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")
    note: Mapped[str] = mapped_column(Text, default="", server_default="")
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiEndpointLink(Base):
    """O vínculo verificável entre um agente ou identidade e um ativo do inventário de IA do endpoint (fase 2A).
    ``basis = 'analyst_confirmed'``: um analista confirmou com a evidência em ``evidence``; ``exact_identifier``
    fica reservado para o identificador presente nas duas fontes. Nunca por nome parecido."""

    __tablename__ = "ai_endpoint_link"
    __table_args__ = (
        CheckConstraint("basis in ('analyst_confirmed','exact_identifier')", name="ck_ai_endpoint_link_basis"),
        CheckConstraint("subject_kind in ('agent','principal')", name="ck_ai_endpoint_link_subject"),
        UniqueConstraint("subject_kind", "subject_id", "device_id", "asset_id", name="uq_ai_endpoint_link"),
        Index("ix_ai_endpoint_link_tenant_subject", "tenant_id", "subject_kind", "subject_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    subject_kind: Mapped[str] = mapped_column(String(16))
    subject_id: Mapped[uuid.UUID]
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    asset_id: Mapped[str] = mapped_column(String(512))
    basis: Mapped[str] = mapped_column(String(32))
    evidence: Mapped[str] = mapped_column(Text, default="", server_default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class SavedQuery(Base):
    """A tenant's own query (the system libraries ship with the code, not here): a Live Discover query
    (``source = 'live'``, run on the endpoints) or a data lake hunt (``source = 'datalake'``, openedr/hunt.py).
    ``created_by`` is the owner; ``visibility = 'private'`` hides it from everyone else (migration 0065)."""

    __tablename__ = "saved_query"
    __table_args__ = (
        # One name per owner (migration 0065): a name taken by someone else's private query is not revealed (I3).
        UniqueConstraint("tenant_id", "created_by", "name", name="uq_saved_query_owner_name"),
        CheckConstraint("source in ('live','datalake')", name="ck_saved_query_source"),
        CheckConstraint("visibility in ('private','tenant')", name="ck_saved_query_visibility"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(32), default="custom")
    mitre: Mapped[list[str]] = mapped_column(JSONB, default=list)
    sql: Mapped[str] = mapped_column(Text)
    variables: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)  # [{name, label, type, default}]
    source: Mapped[str] = mapped_column(String(16), default="live", server_default="live")
    os: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    default_range: Mapped[str | None] = mapped_column(String(16))
    visibility: Mapped[str] = mapped_column(String(16), default="tenant", server_default="tenant")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now, onupdate=utc_now)


class HuntRun(Base):
    """One data lake hunt (openedr/hunt.py): the SQL as written, the window, the status and, for 24 h, the rows."""

    __tablename__ = "hunt_run"
    __table_args__ = (
        CheckConstraint("status in ('running','done','error','cancelled')", name="ck_hunt_run_status"),
        Index("ix_hunt_run_user_status", "tenant_id", "created_by", "status"),
        Index("ix_hunt_run_expires", "expires_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(200))
    query_ref: Mapped[str | None] = mapped_column(String(160))
    # False when the SQL run differs from the referenced query's (audit B2); None without a reference.
    ref_matches: Mapped[bool | None]
    sql: Mapped[str] = mapped_column(Text)
    sql_sha256: Mapped[str] = mapped_column(String(64))
    variables: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    views: Mapped[list[str]] = mapped_column(JSONB, default=list)
    window_from: Mapped[datetime]
    window_to: Mapped[datetime]
    row_limit: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="running")
    query_id: Mapped[str] = mapped_column(String(80))
    columns: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)
    result: Mapped[list[list[Any]] | None] = mapped_column(JSONB)
    row_count: Mapped[int | None] = mapped_column(Integer)
    result_bytes: Mapped[int | None] = mapped_column(BigInteger)  # the tenant's daily quota of stored rows (M3)
    truncated: Mapped[bool] = mapped_column(default=False)
    expired: Mapped[bool] = mapped_column(default=False)
    time_column: Mapped[str | None] = mapped_column(String(256))
    progress: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    started_at: Mapped[datetime] = mapped_column(default=utc_now)
    finished_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]


class LiveQueryRun(Base):
    """One Live Discover execution: the same SQL sent as a LiveQuery action to each target device."""

    __tablename__ = "live_query_run"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    query_ref: Mapped[str | None] = mapped_column(String(160))  # system query id or saved_query id
    sql: Mapped[str] = mapped_column(Text)  # as sent, variables substituted
    reason: Mapped[str] = mapped_column(Text)
    target: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)  # the selector as requested
    device_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)


class InstallLink(Base):
    """A secret, expiring URL on the agent port that returns a thin installer bound to one enrollment
    token. Only the SHA-256 of the secret is stored."""

    __tablename__ = "install_link"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    enrollment_token_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("enrollment_token.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(128))
    secret_digest: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    max_uses: Mapped[int | None] = mapped_column(Integer)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[datetime | None]
    last_used_ip: Mapped[str | None] = mapped_column(String(64))


class InstallGrant(Base):
    """The enrollment credential inside ONE downloaded install script (migration 0013).

    Enrollment tokens are stored only as digests, so the script cannot carry the link's token: each
    download mints a grant instead. ``POST /enroll`` accepts it once, before it expires and while
    its link is not revoked, and then applies the link's enrollment token exactly as if the token
    itself had been presented (tenant, group, tags, expiry, revocation, max uses)."""

    __tablename__ = "install_grant"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    link_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("install_link.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))
    # Migration 0045: the payload SHA-256s the install plan of this grant selected, the only ones
    # ``/install/payload/<grant>/<sha>.tar.gz`` serves it. NULL = a grant minted before the migration (the plan
    # is recomputed); an empty list = no payload download (full installer, Windows).
    allowed_sha256: Mapped[list[str] | None] = mapped_column(JSONB)


class InstallProvision(Base):
    """A Windows ``provision`` document (contract C2, ``POST /install/windows/claim``, migration 0026) waiting for,
    or holding, its Ed25519 signature. The gateway writes the exact document bytes (``pending``); the signer signs
    them with its install-provision key and writes ``signature``/``key_id``/``public_key_hex`` (``signed``) or a
    reason (``failed``). The document carries the grant secret: it is erased (``payload = NULL``) as soon as the
    claim is answered or gave up; only its SHA-256 stays."""

    __tablename__ = "install_provision"
    __table_args__ = (
        CheckConstraint("status in ('pending','signed','failed')", name="ck_install_provision_status"),
        Index("ix_install_provision_pending", "created_at", postgresql_where=text("status = 'pending'")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    link_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("install_link.id", ondelete="CASCADE"), index=True)
    grant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("install_grant.id", ondelete="CASCADE"), index=True)
    payload: Mapped[bytes | None] = mapped_column(LargeBinary)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(8), default="pending", server_default="pending")
    signature: Mapped[str | None] = mapped_column(String(128))
    key_id: Mapped[str | None] = mapped_column(String(16))
    public_key_hex: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    signed_at: Mapped[datetime | None]


class AgentRelease(Base):
    """A signed agent payload (agent ``release/sign.sh``: manifest.json + Ed25519 manifest.sig) that
    install scripts download from the gateway. Platform-wide, like the update packages (migration 0013).

    Channels and sources (migration 0014): an upload is ``stable`` and promoted at upload time; the
    importer (openedr/release_sync.py) brings ``stable`` or ``beta`` releases from the agent's CI with
    the channel and date of the vendor-signed ``release.json``. Only promoted releases are candidates
    for the per-arch selection (install_links.active_releases)."""

    __tablename__ = "agent_release"
    __table_args__ = (
        CheckConstraint("arch in ('x86_64','aarch64','windows-x86_64')", name="ck_agent_release_arch"),
        CheckConstraint(
            "(msi_sha256 IS NULL) = (msi_size IS NULL) AND (msi_sha256 IS NULL OR arch = 'windows-x86_64')",
            name="ck_agent_release_msi",
        ),
        CheckConstraint(
            "(msi_release_document IS NULL AND msi_release_signature IS NULL) OR "
            "(msi_release_document IS NOT NULL AND msi_release_signature IS NOT NULL AND "
            "arch = 'windows-x86_64' AND msi_sha256 IS NOT NULL AND "
            "octet_length(msi_release_document) BETWEEN 1 AND 262144 AND octet_length(msi_release_signature) = 64)",
            name="ck_agent_release_msi_proof",
        ),
        CheckConstraint("channel in ('stable','beta')", name="ck_agent_release_channel"),
        CheckConstraint("source in ('upload','github','index')", name="ck_agent_release_source"),
        CheckConstraint("engine_abi IS NULL OR engine_abi >= 0", name="ck_agent_release_engine_abi"),
        UniqueConstraint("version", "arch", name="uq_agent_release_version_arch"),
        Index("ix_agent_release_arch_channel", "arch", "channel"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    version: Mapped[str] = mapped_column(String(64))
    arch: Mapped[str] = mapped_column(String(16))
    sha256: Mapped[str] = mapped_column(String(64), unique=True)  # of the .tar.gz, embedded in the script
    size: Mapped[int] = mapped_column(BigInteger)
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    installer_sha256: Mapped[str] = mapped_column(String(64))  # bin/sensor-installer, from the signed manifest
    release_key: Mapped[str] = mapped_column(String(64))  # Ed25519 public key (hex) that verified the manifest
    mode: Mapped[str] = mapped_column(String(16))  # unit set: supervisor | systemd | none
    contents: Mapped[dict[str, Any]] = mapped_column(default=dict)  # {"bin": [...], "systemd": [...], ...}
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    uploaded_at: Mapped[datetime] = mapped_column(default=utc_now, index=True)
    withdrawn_at: Mapped[datetime | None]
    withdrawn_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    channel: Mapped[str] = mapped_column(String(16), default="stable", server_default="stable")
    source: Mapped[str] = mapped_column(String(16), default="upload", server_default="upload")
    source_ref: Mapped[str | None] = mapped_column(String(512))  # "owner/repo@tag" or the release.json URL
    published_at: Mapped[datetime | None]  # release.json `published_at` (signed by the vendor)
    promoted_at: Mapped[datetime | None]
    promoted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL", name="fk_agent_release_promoted_by")
    )
    # The AV engine ABI of the payload (release.json payload asset ``engine_abi``, migration 0017), which
    # filters the content packs its catalog offers by ``min_engine``; NULL = not published.
    engine_abi: Mapped[int | None]
    # Windows (contract C2, migration 0026): the release's MSI (``kind: windows_msi``), stored as
    # ``<msi_sha256>.msi`` next to the payload; only on ``windows-x86_64`` releases.
    msi_sha256: Mapped[str | None] = mapped_column(String(64))
    msi_size: Mapped[int | None] = mapped_column(BigInteger)
    # Independent vendor attestation for automatic Windows updates. Manual uploads without it
    # remain installable by administrators but are never offered for automatic execution.
    msi_release_document: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    msi_release_signature: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)


class AgentReleaseKey(Base):
    """Release-key trust the importer learned (migration 0033, docs/features/release-key-rotation.md). The root
    stays ``OPENEDR_AGENT_RELEASE_PUBLIC_KEYS``; a row adds a key (``status = 'trusted'``, learned through a
    signed rotation link ``release-key-chain.json`` from a trusted key, or from the ``keys`` of the
    ``release-keyring.json`` of a verified release) or revokes one for good (``status = 'revoked'``, from the
    ``revoked`` of a verified release's keyring; it also beats a root of the environment). Trusted set =
    (environment roots + trusted rows) - revoked rows. A revoked row never goes back to trusted."""

    __tablename__ = "agent_release_key"
    __table_args__ = (
        CheckConstraint("key ~ '^[0-9a-f]{64}$'", name="ck_agent_release_key_key"),
        CheckConstraint("status in ('trusted','revoked')", name="ck_agent_release_key_status"),
        CheckConstraint("via in ('chain','keyring')", name="ck_agent_release_key_via"),
    )
    key: Mapped[str] = mapped_column(String(64), primary_key=True)  # Ed25519 public key, 64 lowercase hex
    status: Mapped[str] = mapped_column(String(16))
    via: Mapped[str] = mapped_column(String(16))  # how it was learned (or revoked): chain | keyring
    learned_from: Mapped[str | None] = mapped_column(String(64))  # the trusted key that vouched for it
    release_version: Mapped[str | None] = mapped_column(String(64))  # the release.json that brought it
    source_ref: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    revoked_at: Mapped[datetime | None]


class AgentReleaseGplSource(Base):
    """The GPL source tarball of an agent release (``kind: gpl_source``, ``ebpf-gpl-sources-<version>.tar.gz``,
    migration 0033): imported with the release's payloads (size and SHA-256 from the signed release.json),
    stored as ``<package dir>/agent-releases/<sha256>.gpl.tar.gz`` and served at ``/pkg/gpl/<name>`` for the
    written offer the payload carries (share/licenses/OFERTA-CODIGO-FONTE.txt). Never pruned: the offer holds
    for three years after the last host got the binaries, longer than a payload stays in the window."""

    __tablename__ = "agent_release_gpl_source"
    __table_args__ = (
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_agent_release_gpl_source_sha256"),
        CheckConstraint("size > 0", name="ck_agent_release_gpl_source_size"),
        CheckConstraint("source in ('github','index')", name="ck_agent_release_gpl_source_source"),
    )
    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    version: Mapped[str] = mapped_column(String(64), unique=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    size: Mapped[int] = mapped_column(BigInteger)
    source: Mapped[str] = mapped_column(String(16))
    source_ref: Mapped[str | None] = mapped_column(String(512))
    imported_at: Mapped[datetime] = mapped_column(default=utc_now)


class AgentReleaseSelection(Base):
    """Which release install scripts use for one architecture (migration 0014). Without a row: the
    newest promoted stable release (``latest``)."""

    __tablename__ = "agent_release_selection"
    __table_args__ = (
        CheckConstraint("arch in ('x86_64','aarch64','windows-x86_64')", name="ck_agent_release_selection_arch"),
        CheckConstraint("channel in ('stable','beta')", name="ck_agent_release_selection_channel"),
        CheckConstraint("mode in ('latest','n_minus_1','pinned')", name="ck_agent_release_selection_mode"),
    )
    arch: Mapped[str] = mapped_column(String(16), primary_key=True)
    channel: Mapped[str] = mapped_column(String(16), default="stable", server_default="stable")
    mode: Mapped[str] = mapped_column(String(16), default="latest", server_default="latest")
    release_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_release.id", ondelete="SET NULL"))
    auto_promote: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class ReleaseRing(Base):
    """An update ring (migration 0023, contract §16, docs/features/release-rings.md). Platform-wide, like the
    agent releases. ``position`` orders the rings: the first follows the release selection, each next one
    receives its predecessor's release once the predecessor passed its gate (``soak_hours`` with the release,
    ``min_healthy_pct`` of its hosts on it and healthy, no rolled-back install), by itself when
    ``auto_progress``. Exactly one ring is the default."""

    __tablename__ = "release_ring"
    __table_args__ = (
        CheckConstraint("name ~ '^[a-z0-9][a-z0-9_-]{0,31}$'", name="ck_release_ring_name"),
        CheckConstraint("position >= 0", name="ck_release_ring_position"),
        CheckConstraint("soak_hours BETWEEN 0 AND 8760", name="ck_release_ring_soak"),
        CheckConstraint("min_healthy_pct BETWEEN 0 AND 100", name="ck_release_ring_healthy"),
        CheckConstraint("min_hosts BETWEEN 0 AND 100000", name="ck_release_ring_min_hosts"),
        UniqueConstraint("position", name="uq_release_ring_position"),
        Index("uq_release_ring_default", "is_default", unique=True, postgresql_where=text("is_default")),
    )
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    position: Mapped[int] = mapped_column(Integer)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    soak_hours: Mapped[int] = mapped_column(Integer, default=24, server_default="24")
    min_healthy_pct: Mapped[int] = mapped_column(Integer, default=95, server_default="95")
    # Migration 0025 (audit M2): the gate needs at least this many hosts in the ring (0 = an empty ring passes
    # on time alone).
    min_hosts: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    auto_progress: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    description: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


class ReleaseRingState(Base):
    """Per (ring, arch): the release the ring's catalog lists and since when (migration 0023). ``pinned``: an
    administrator chose it, progression leaves it alone. ``downgrade_until``: until then the ``updating`` chunk
    of the ring's capable agents carries ``allow_downgrade_to`` = this release (contract §8.8)."""

    __tablename__ = "release_ring_state"
    __table_args__ = (
        CheckConstraint("arch in ('x86_64','aarch64','windows-x86_64')", name="ck_release_ring_state_arch"),
    )
    ring: Mapped[str] = mapped_column(ForeignKey("release_ring.name", ondelete="CASCADE"), primary_key=True)
    arch: Mapped[str] = mapped_column(String(16), primary_key=True)
    release_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_release.id", ondelete="SET NULL"))
    since: Mapped[datetime] = mapped_column(default=utc_now)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    downgrade_until: Mapped[datetime | None]
    # Migration 0025 (audit M1): a downgrade authorisation is requested with the pin and takes effect only once
    # an independent platform administrator approves it (``downgrade_until`` = approval + ``downgrade_hours``).
    downgrade_hours: Mapped[int | None] = mapped_column(Integer)
    downgrade_reason: Mapped[str | None] = mapped_column(String(500))
    downgrade_requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    downgrade_requested_at: Mapped[datetime | None]
    downgrade_approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


class ContentRingState(Base):
    """Per (release ring, content slot): the highest AV content pack the ring's catalogs may offer and since when
    (K3 content rings, migration 0035, openedr/content_rings.py). The first ring follows the newest stored pack of
    the slot; each next ring receives its predecessor's pack once it passed the content gate (soak, hosts, no
    content refusal, detection rate of its new rules). ``pinned``: an administrator held it (``recuo``), progression
    leaves it alone."""

    __tablename__ = "content_ring_state"
    ring: Mapped[str] = mapped_column(ForeignKey("release_ring.name", ondelete="CASCADE"), primary_key=True)
    slot: Mapped[str] = mapped_column(String(32), primary_key=True)
    pack_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("av_content_pack.id", ondelete="SET NULL"))
    since: Mapped[datetime] = mapped_column(default=utc_now)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


class ContentRollbackRequest(Base):
    """A rollback signal of the content job (K3, openedr/content_rings.py, migration 0040): a NEW rule of a slot's
    newest pack fired on too many hosts of enough tenants. While ``pending`` the slot's track is paused (no ring
    receives that pack or a newer one); a platform administrator ``confirmed`` it (the pack is withdrawn and the
    offending rules suppressed platform-wide) or ``dismissed`` it (the track resumes). One request per pack, ever:
    the job never reopens a decided one. ``offending``: rule id -> {devices, weighted, tenants}."""

    __tablename__ = "content_rollback_request"
    __table_args__ = (
        CheckConstraint("status in ('pending','confirmed','dismissed')", name="ck_content_rollback_request_status"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    pack_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("av_content_pack.id", ondelete="CASCADE"), unique=True, index=True
    )
    slot: Mapped[str] = mapped_column(String(32))
    sequence: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    hosts: Mapped[int] = mapped_column(Integer, default=0)
    tenants: Mapped[int] = mapped_column(Integer, default=0)
    offending: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    decided_at: Mapped[datetime | None]
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    decision_reason: Mapped[str] = mapped_column(String(256), default="")


class ReleaseRingGroup(Base):
    """A tenant's group assigned to a ring (migration 0023); a device's own ``release_ring`` wins."""

    __tablename__ = "release_ring_group"
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), primary_key=True)
    group_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    ring: Mapped[str] = mapped_column(ForeignKey("release_ring.name", ondelete="CASCADE"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class AgentReleaseSync(Base):
    """The release importer's single row (id 1): its lease, what it is configured with (never the token),
    the last run, and the console's "run now" request (migration 0014)."""

    __tablename__ = "agent_release_sync"
    __table_args__ = (CheckConstraint("id = 1", name="ck_agent_release_sync_singleton"),)
    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1)
    lease_owner: Mapped[str | None] = mapped_column(String(128))
    lease_until: Mapped[datetime | None]
    heartbeat_at: Mapped[datetime | None]
    source: Mapped[str | None] = mapped_column(String(16))  # github | index | None (not configured)
    source_name: Mapped[str | None] = mapped_column(String(256))  # owner/repo or the index host
    interval_s: Mapped[int | None] = mapped_column(Integer)
    requested_at: Mapped[datetime | None]
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    last_started_at: Mapped[datetime | None]
    last_finished_at: Mapped[datetime | None]
    last_outcome: Mapped[str | None] = mapped_column(String(16))  # ok | partial | error | not_configured | no_license
    last_error: Mapped[str | None] = mapped_column(String(500))
    # Migration 0047: when content was last brought up to date (a run that reached the source, or an air-gap bundle)
    # and how many runs failed since; what the console calls the content age and the sync failures.
    content_updated_at: Mapped[datetime | None]
    failures_since_ok: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_counts: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default="{}")
    last_rejections: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    # sha256 (from a verified release.json) -> {asset, reason, keys, at}: payloads refused for a
    # deterministic reason are not downloaded again until the release keys change.
    rejected: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default="{}")
    # Migration 0050: configuration warnings the service writes at each heartbeat (console text, never a token), e.g.
    # OPENEDR_AGENT_RELEASE_INDEX_TOKEN ignored for the distribution server.
    config_warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")


class ReleaseTrackStamp(Base):
    """The newest signed track timestamp the release importer accepted per index (host + track directory,
    migration 0039): an older one, even if still valid, is refused (anti-rollback; security review M2)."""

    __tablename__ = "release_track_stamp"
    track: Mapped[str] = mapped_column(String(255), primary_key=True)
    issued_at: Mapped[datetime]
    updated_at: Mapped[datetime]


class FileTransfer(Base):
    """A file an agent sends to the platform for one response action (``UploadFile``, ``UploadFolder``,
    ``UploadSafestoreFile``, ``CollectDiagnostics``; agent contract resposta-remota.md §3.1).

    The action carries a single-use URL ``/files/<token>?Expires=<epoch>`` on the gateway; only the SHA-256 of
    the token is stored. The gateway marks it used on the first PUT, writes the bytes to the collected-files
    volume and records size and SHA-256; the agent's result later reports the SHA-256 it sent (``agent_sha256``).
    """

    __tablename__ = "file_transfer"
    __table_args__ = (
        CheckConstraint("state in ('pending','stored','failed','expired')", name="ck_file_transfer_state"),
        Index("ix_file_transfer_tenant_device", "tenant_id", "device_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("action.id", ondelete="CASCADE"), unique=True)
    kind: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(Text)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    max_bytes: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    stored_at: Mapped[datetime | None]
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    agent_sha256: Mapped[str | None] = mapped_column(String(64))
    failure: Mapped[str | None] = mapped_column(Text)


class StagedFile(Base):
    """Responder-uploaded bytes, bound to one tenant/device/operator before signing a delivery action."""

    __tablename__ = "staged_file"
    __table_args__ = (
        CheckConstraint("state in ('receiving','stored','claimed','failed','expired')", name="ck_staged_file_state"),
        CheckConstraint("size_bytes >= 0 AND size_bytes <= 67108864", name="ck_staged_file_size"),
        Index("ix_staged_file_expiry", "expires_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    # Keep the reservation until its bytes are reclaimed, even when a device is removed.
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"), unique=True)
    filename: Mapped[str] = mapped_column(String(255))
    state: Mapped[str] = mapped_column(String(16), default="receiving")
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]


class TerminalSession(Base):
    """A Live Response terminal: the agent's reverse PTY bridged to one operator by the relay."""

    __tablename__ = "terminal_session"
    __table_args__ = (
        CheckConstraint(
            "state in ('pending','connected','closed','failed','expired')", name="ck_terminal_session_state"
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), index=True)
    action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    operator_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    purpose: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(16), default="pending")
    jwt_jti: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    agent_connected_at: Mapped[datetime | None]
    operator_connected_at: Mapped[datetime | None]
    closed_at: Mapped[datetime | None]
    close_reason: Mapped[str | None] = mapped_column(Text)
    bytes_from_agent: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_to_agent: Mapped[int] = mapped_column(BigInteger, default=0)


class TerminalTranscript(Base):
    """What crossed a terminal session, in order (the agent keeps no audit of its own)."""

    __tablename__ = "terminal_transcript"
    __table_args__ = (
        CheckConstraint("direction in ('in','out','resize','event')", name="ck_terminal_transcript_direction"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("terminal_session.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), index=True)
    at: Mapped[datetime] = mapped_column(default=utc_now)
    direction: Mapped[str] = mapped_column(String(8))
    data: Mapped[bytes] = mapped_column(LargeBinary)


class MaintenanceToken(Base):
    """Maintenance authorization for one device (agent contract §15, migration 0024): the API queues it, the
    signer writes the signed envelope (the action key, ``MAINTENANCE``/``MaintenanceAuthorization``). The
    envelope is a bearer authorization to uninstall the agent: only admins download it, each time audited."""

    __tablename__ = "maintenance_token"
    __table_args__ = (
        CheckConstraint("purpose in ('uninstall','maintenance')", name="ck_maintenance_token_purpose"),
        CheckConstraint("state in ('queued','signed','failed')", name="ck_maintenance_token_state"),
        CheckConstraint(
            "not_after > not_before AND not_after <= not_before + interval '24 hours'",
            name="ck_maintenance_token_window",
        ),
        Index("ix_maintenance_token_device", "device_id", "created_at"),
        Index("ix_maintenance_token_queued", "created_at", postgresql_where=text("state = 'queued'")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    not_before: Mapped[datetime]
    not_after: Mapped[datetime]
    state: Mapped[str] = mapped_column(String(16), default="queued", server_default="queued")
    envelope: Mapped[str | None] = mapped_column(Text)
    key_id: Mapped[str | None] = mapped_column(String(128))
    error: Mapped[str | None] = mapped_column(String(500))
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    # Migration 0025 (audit B2): the envelope is handed out once; the download erases it and records when.
    downloaded_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    signed_at: Mapped[datetime | None]


# --- intelligence sharing with SEGARK (docs/features/intel-sharing.md, contract K7; migration 0037) -----

INTEL_EXPORT_STATES = ("pending", "sent", "failed", "discarded")
INTEL_ERASURE_STATES = ("none", "pending", "done", "failed")


class IntelSharing(Base):
    """The tenant's consent to share threat intelligence with SEGARK: one row per tenant.

    ``level`` 0 (off, the default) .. 3; the levels are cumulative (3 = metadata + automatic samples + manual
    submissions). Accepting records the terms version, who and when; revoking sets ``revoked_at``, drops
    the level to 0, stops the exporter at once and asks the intel to erase what it holds (``erasure_*``).
    Every change is also in the audit chain (``intel.sharing_*``)."""

    __tablename__ = "intel_sharing"
    __table_args__ = (
        CheckConstraint("level between 0 and 3", name="ck_intel_sharing_level"),
        CheckConstraint("erasure_state in ('none','pending','done','failed')", name="ck_intel_sharing_erasure"),
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"), primary_key=True)
    level: Mapped[int] = mapped_column(SmallInteger, default=0)
    terms_version: Mapped[str | None] = mapped_column(String(32))
    accepted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    accepted_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    # Exporter state: the level-1 window already exported, the consent last declared to the intel.
    export_cursor: Mapped[datetime | None]
    declared_at: Mapped[datetime | None]
    last_export_at: Mapped[datetime | None]
    last_export_error: Mapped[str | None] = mapped_column(String(500))
    erasure_state: Mapped[str] = mapped_column(String(16), default="none")
    erasure_requested_at: Mapped[datetime | None]
    erasure_done_at: Mapped[datetime | None]
    erasure_error: Mapped[str | None] = mapped_column(String(500))


class IntelExport(Base):
    """One signed batch for the intel (its id is the ``batch_id``: a retry resends the same bytes, so the
    intel answers ``duplicate`` instead of storing twice). ``payload`` is exactly what was signed; a sample
    batch points at the collected file whose bytes go with it."""

    __tablename__ = "intel_export"
    __table_args__ = (
        CheckConstraint("kind in ('metadata','sample')", name="ck_intel_export_kind"),
        CheckConstraint("state in ('pending','sent','failed','discarded')", name="ck_intel_export_state"),
        Index("ix_intel_export_tenant_state", "tenant_id", "state", "created_at"),
        Index(
            "uq_intel_export_sample",
            "tenant_id",
            "sample_sha256",
            unique=True,
            postgresql_where=text("kind = 'sample' AND state <> 'discarded'"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    kind: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str | None] = mapped_column(String(16))  # samples: auto | manual
    level: Mapped[int] = mapped_column(SmallInteger)
    records: Mapped[int] = mapped_column(Integer, default=0)
    sample_sha256: Mapped[str | None] = mapped_column(String(64))
    file_transfer_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("file_transfer.id", ondelete="SET NULL"))
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    signature: Mapped[str] = mapped_column(String(128))
    state: Mapped[str] = mapped_column(String(16), default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    next_attempt_at: Mapped[datetime] = mapped_column(default=utc_now)
    sent_at: Mapped[datetime | None]
    http_status: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(String(500))


class IntelSubmission(Base):
    """Level 3: an analyst asked to send one alert's file to SEGARK for analysis. Only a file already on the
    platform (collected or uploaded from the quarantine, verified) can be sent; the exporter turns the
    submission into a sample batch."""

    __tablename__ = "intel_submission"
    __table_args__ = (
        CheckConstraint("state in ('queued','sent','failed','discarded')", name="ck_intel_submission_state"),
        UniqueConstraint("tenant_id", "sha256", name="uq_intel_submission_sha"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert.id", ondelete="SET NULL"))
    sha256: Mapped[str] = mapped_column(String(64))
    file_transfer_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("file_transfer.id", ondelete="SET NULL"))
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    requested_at: Mapped[datetime] = mapped_column(default=utc_now)
    state: Mapped[str] = mapped_column(String(16), default="queued")
    export_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("intel_export.id", ondelete="SET NULL"))
    error: Mapped[str | None] = mapped_column(String(500))


class IntelReputationCache(Base):
    """The global (cross-customer) verdict of a hash, filled by the exporter off the hot path. The agent
    lookup only reads it (``ok`` and unexpired) and marks misses ``pending``; anything else is ``unknown``."""

    __tablename__ = "intel_reputation_cache"
    __table_args__ = (
        CheckConstraint("state in ('pending','ok','error')", name="ck_intel_reputation_cache_state"),
        Index("ix_intel_reputation_cache_pending", "requested_at", postgresql_where=text("state <> 'ok'")),
        Index(
            "ix_intel_reputation_cache_retro", "retro_pending_at", postgresql_where=text("retro_pending_at IS NOT NULL")
        ),
        Index("ix_intel_reputation_cache_watch", "expires_at", postgresql_where=text("watch_until IS NOT NULL")),
    )
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    state: Mapped[str] = mapped_column(String(16), default="pending")
    status: Mapped[str | None] = mapped_column(String(16))
    category: Mapped[str | None] = mapped_column(String(16))
    name: Mapped[str | None] = mapped_column(String(200))
    requested_at: Mapped[datetime] = mapped_column(default=utc_now)
    fetched_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    # Migration 0063 (SEGARK Labs phase 1). A sample's hash the platform keeps asking about after the verdict expires
    # (a late Labs verdict), until then; and since when the C6 correlation (devices that saw the hash before it
    # became ``known``) waits for the exporter (cleared when done).
    watch_until: Mapped[datetime | None]
    retro_pending_at: Mapped[datetime | None]


class IntelAutoCollect(Base):
    """One automatic sample request of the platform (C2, migration 0063): the action it queued for an alert's file.

    ``state``: ``requested`` while the action runs; ``collected`` (the file is on the platform and the exporter sends
    it, bound to the alert's device and time as any sample); ``refused`` (the agent's own sample limits: type, path,
    size, hash, rate; or nothing to ask for) is final for that hash; ``failed`` (offline, expired, an error) lets a
    later cycle try again, up to ``collect.MAX_ATTEMPTS``. The rows of the last hour are the quotas."""

    __tablename__ = "intel_auto_collect"
    __table_args__ = (
        CheckConstraint("state in ('requested','collected','refused','failed')", name="ck_intel_auto_collect_state"),
        CheckConstraint("kind in ('UploadFile','UploadSafestoreFile')", name="ck_intel_auto_collect_kind"),
        Index("ix_intel_auto_collect_tenant_sha", "tenant_id", "sha256"),
        Index("ix_intel_auto_collect_tenant_created", "tenant_id", "created_at"),
        Index("ix_intel_auto_collect_open", "tenant_id", postgresql_where=text("state = 'requested'")),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    sha256: Mapped[str] = mapped_column(String(64))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert.id", ondelete="SET NULL"))
    action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(32))
    state: Mapped[str] = mapped_column(String(16), default="requested")
    error: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class IntelFeedState(Base):
    """The SEGARK global reputation feed this installation applied (C10, migration 0064): one row (``id`` 1).

    ``ring``/``seq``/``snapshot_seq``/``kind``/``key_id``/``suspended``/``issued_at``/``expires_at`` describe the last
    manifest APPLIED (the last valid one: a refused package never changes them); ``applied_at`` when and ``source``
    how (``dist`` or ``import``). ``last_outcome``/``last_error`` are the last check of the sync cycle or import (a
    download error or a refused package); ``last_reject`` keeps the last refused package (reason and seq) so the same
    refusal is audited once."""

    __tablename__ = "intel_feed_state"
    __table_args__ = (CheckConstraint("id = 1", name="ck_intel_feed_state_singleton"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    ring: Mapped[str | None] = mapped_column(String(16))
    seq: Mapped[int | None] = mapped_column(BigInteger)
    snapshot_seq: Mapped[int | None] = mapped_column(BigInteger)
    kind: Mapped[str | None] = mapped_column(String(8))
    key_id: Mapped[str | None] = mapped_column(String(64))
    manifest_sha256: Mapped[str | None] = mapped_column(String(64))
    suspended: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    issued_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    applied_at: Mapped[datetime | None]
    source: Mapped[str | None] = mapped_column(String(16))
    entries: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    last_checked_at: Mapped[datetime | None]
    last_outcome: Mapped[str | None] = mapped_column(String(16))
    last_error: Mapped[str | None] = mapped_column(String(500))
    last_error_at: Mapped[datetime | None]
    last_reject: Mapped[str | None] = mapped_column(String(200))
    failures: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    # Resumo das entradas ``malware`` que o pacote pôs nas ``av_blocklist`` dos dispositivos na última recompilação
    # (migração 0073, ``feed.refresh_blocklists``): quando muda, os tenants são recompilados.
    block_digest: Mapped[str | None] = mapped_column(String(64))


class IntelFeedEntry(Base):
    """One active entry of the applied feed (C7 ``entries``): a hash a SEGARK reviewer condemned (``malware`` or
    ``pua``). Past ``expires_at`` it stops counting at once (every read filters it); a removal or the next snapshot
    deletes it. ``retro_pending_at``: a NEW entry whose retrospective correlation (C6, every tenant) has not run yet."""

    __tablename__ = "intel_feed_entry"
    __table_args__ = (
        CheckConstraint("verdict in ('malware','pua')", name="ck_intel_feed_entry_verdict"),
        CheckConstraint("score >= 0 AND score <= 100", name="ck_intel_feed_entry_score"),
        Index("ix_intel_feed_entry_expires", "expires_at"),
        Index("ix_intel_feed_entry_retro", "retro_pending_at", postgresql_where=text("retro_pending_at IS NOT NULL")),
        # A leitura da lista de bloqueio (``compiler.load_feed_blocks``, migração 0073).
        Index("ix_intel_feed_entry_block", "verdict", "published_at"),
    )
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    verdict: Mapped[str] = mapped_column(String(8))
    name: Mapped[str | None] = mapped_column(String(120))
    score: Mapped[int] = mapped_column(Integer)
    score_version: Mapped[str] = mapped_column(Text)
    reason_id: Mapped[str] = mapped_column(Text)
    version: Mapped[int] = mapped_column(BigInteger)
    published_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    seq: Mapped[int] = mapped_column(BigInteger)
    retro_pending_at: Mapped[datetime | None]


class SavedSearch(Base):
    """A data lake search kept by an analyst (docs/features/busca-no-data-lake.md, migration 0058).

    ``definition`` is the console builder's search (``kind='events'``: feed, filters, window, columns) or an
    indicator lookup (``kind='ioc'``), validated by ``openedr.saved_searches`` with the rules of ``openedr.search``.
    ``private``: only the owner sees it; ``tenant``: everyone in the organisation reads and runs it, the owner and the
    administrators change it."""

    __tablename__ = "saved_search"
    __table_args__ = (
        CheckConstraint("visibility in ('private','tenant')", name="ck_saved_search_visibility"),
        CheckConstraint("kind in ('events','ioc')", name="ck_saved_search_kind"),
        CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_saved_search_definition_object"),
        CheckConstraint("jsonb_typeof(tags) = 'array'", name="ck_saved_search_tags_array"),
        CheckConstraint("length(btrim(name)) >= 3", name="ck_saved_search_name"),
        Index("ix_saved_search_owner", "owner_id", "updated_at"),
        Index("ix_saved_search_tenant", "tenant_id", "visibility", "updated_at"),
        Index("uq_saved_search_owner_name", "owner_id", text("lower(name)"), unique=True),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(String(1000))
    visibility: Mapped[str] = mapped_column(String(16), default="private")
    kind: Mapped[str] = mapped_column(String(16))
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB)
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    last_run_at: Mapped[datetime | None]
    run_count: Mapped[int] = mapped_column(BigInteger, default=0)


# --- logical delete (openedr/deletion.py, docs/features/exclusao.md; migration 0061) ------------------------

DELETION_KINDS = ("alert", "case", "device")


#: Execution option that lets one statement see deleted alerts and cases (the trash, restore, purge, the ingest's
#: dedup): ``select(Alert).execution_options(**INCLUDE_DELETED)``.
INCLUDE_DELETED: dict[str, Any] = {"include_deleted": True}


def _not_deleted(cls: Any) -> Any:
    return cls.deleted_at.is_(None)


@event.listens_for(Session, "do_orm_execute")
def _hide_deleted(state: ORMExecuteState) -> None:
    """Every ORM SELECT naming Alert or InvestigationCase gets ``deleted_at IS NULL`` for each of them, in the WHERE
    or in the join's ON (an outer join to a deleted case finds no case), in subqueries too. Column refreshes and
    relationship loads of an object already loaded are left alone."""
    if not state.is_select or state.is_column_load or state.is_relationship_load:
        return
    if state.execution_options.get("include_deleted", False):
        return
    state.statement = state.statement.options(
        with_loader_criteria(Alert, _not_deleted, include_aliases=True),
        with_loader_criteria(InvestigationCase, _not_deleted, include_aliases=True),
    )


# --- guarda das senhas de recuperação do BitLocker (contrato do agente §26, openedr/recovery_keys.py; 0072) -------

RECOVERY_KEY_STATES = ("active", "superseded", "revealed")


class TenantDataKey(Base):
    """A chave de dados (DEK) de um tenant, cifrada pela chave da instalação (``OPENEDR_RECOVERY_KEK``)."""

    __tablename__ = "tenant_data_key"
    __table_args__ = (UniqueConstraint("tenant_id", name="uq_tenant_data_key_tenant"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    kek_id: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class RecoveryKey(Base):
    """Uma senha de recuperação guardada (um protetor de senha numérica de um volume). O segredo só existe cifrado
    em ``ciphertext``; a lista da console nunca o lê. ``key_id``: os 8 primeiros hexadecimais do protetor."""

    __tablename__ = "recovery_key"
    __table_args__ = (
        CheckConstraint("state in ('active','superseded','revealed')", name="ck_recovery_key_state"),
        UniqueConstraint("device_id", "volume_id", "protector_id", name="uq_recovery_key_protector"),
        Index("ix_recovery_key_key_id", "tenant_id", "key_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    volume_id: Mapped[str] = mapped_column(String(64))
    mount: Mapped[str] = mapped_column(String(64), default="", server_default="")
    protector_id: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(8))
    kind: Mapped[str] = mapped_column(String(40))
    dek_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant_data_key.id"))
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    created_at: Mapped[datetime | None]  # quando o agente leu a senha (``created_at`` do pedido)
    escrowed_at: Mapped[datetime] = mapped_column(default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)
    superseded_at: Mapped[datetime | None]
    revealed_at: Mapped[datetime | None]
    revealed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


class AiGovernancePolicy(Base):
    """Política ``app_control`` v2 da governança ativa de IA (fase 3A; openedr/ai_governance.py, migration 0080;
    contrato do agente ``governanca-ativa.md`` §2). Uma linha por revisão salva: a vigente é a mais recente. ``rev`` é
    única no cliente (o broker vincula a aprovação à revisão: ``policy_changed``). ``document`` é o documento inteiro,
    já validado pelo esquema estrito do agente (``ai_governance_policy.validate``)."""

    __tablename__ = "ai_governance_policy"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rev", name="uq_ai_governance_policy_rev"),
        Index("ix_ai_governance_policy_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    rev: Mapped[str] = mapped_column(String(64))
    document: Mapped[dict[str, Any]]
    comment: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiToolApproval(Base):
    """Decisão humana sobre uma chamada de ferramenta retida (``ask``) — fase 3A, contrato ``governanca-ativa.md``
    §6. Uma por pendência (``device_id`` + ``pending_id``). ``binding``/``binding_hash`` são o vínculo do §6.1, montado
    da linha ``ai_tool_calls`` da pendência; ``summary`` é o resumo redigido (ferramenta, classe, nomes das chaves,
    bytes): nunca argumentos. Com ``four_eyes``, ``first_by`` aprova e ``second_by`` (independente) confirma; só então
    a ação ``CORE/AiToolApproval`` é emitida (``action_id``), com ``requested_by``/``approved_by`` = os dois (o
    assinador exige quatro olhos). O estado é derivado da ação, das datas e do registro de chamadas."""

    __tablename__ = "ai_tool_approval"
    __table_args__ = (
        UniqueConstraint("device_id", "pending_id", name="uq_ai_tool_approval_pending"),
        UniqueConstraint("approval_id", name="uq_ai_tool_approval_id"),
        CheckConstraint("verdict in ('approve','deny')", name="ck_ai_tool_approval_verdict"),
        Index("ix_ai_tool_approval_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    approval_id: Mapped[str] = mapped_column(String(64))
    pending_id: Mapped[str] = mapped_column(String(64))
    call_id: Mapped[str | None] = mapped_column(String(64))
    verdict: Mapped[str] = mapped_column(String(8))
    binding: Mapped[dict[str, Any]]
    binding_hash: Mapped[str] = mapped_column(String(64))
    summary: Mapped[dict[str, Any]]
    four_eyes: Mapped[bool] = mapped_column(Boolean, default=False)
    ttl_s: Mapped[int] = mapped_column(Integer)
    pending_expires_at: Mapped[datetime]
    note: Mapped[str | None] = mapped_column(Text)
    first_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    first_at: Mapped[datetime] = mapped_column(default=utc_now)
    second_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    second_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    # fase 5 (migration 0084): a mudança da ferramenta ou do servidor invalidou esta aprovação na plataforma
    invalidated_at: Mapped[datetime | None]
    invalidated_reason: Mapped[str | None] = mapped_column(String(64))
    invalidated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ai_supply_assessment.id", ondelete="SET NULL", use_alter=True)
    )


class AiGatewayLock(Base):
    """Trava da camada gateway (fase 3A, contrato ``governanca-ativa.md`` §12; a interface que a 3C usa). Travar é
    imediato (um responder, a ação ``CORE/AiGatewayLock`` com ``op: lock``); liberar exige dois operadores
    independentes (``unlock_requested_by`` pede, ``unlock_approved_by`` confirma; o assinador exige quatro olhos no
    ``unlock``). A trava não expira sozinha. O recibo do agente fica no resultado da ação; o estado é derivado das
    ações (``ai_governance.lock_state``)."""

    __tablename__ = "ai_gateway_lock"
    __table_args__ = (
        UniqueConstraint("lock_id", name="uq_ai_gateway_lock_id"),
        CheckConstraint("scope in ('ai_instance','ai_session','host')", name="ck_ai_gateway_lock_scope"),
        Index("ix_ai_gateway_lock_tenant_created", "tenant_id", "created_at"),
        Index("ix_ai_gateway_lock_device", "device_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    lock_id: Mapped[str] = mapped_column(String(64))
    scope: Mapped[str] = mapped_column(String(16))
    target: Mapped[str | None] = mapped_column(String(64))
    order_id: Mapped[str | None] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    lock_action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))
    unlock_reason: Mapped[str | None] = mapped_column(Text)
    unlock_requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    unlock_requested_at: Mapped[datetime | None]
    unlock_approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    unlock_approved_at: Mapped[datetime | None]
    unlock_action_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("action.id", ondelete="SET NULL"))


# --- resposta coordenada de IA (governança de IA, fase 3C; openedr/ai_response.py, migration 0082) ---------------


class AiResponseOrder(Base):
    """A ordem central da resposta coordenada (plano do agente §12.1, contrato ``resposta-coordenada-ia.md``).

    ``order_id`` (``rco-…``) é o identificador que vai às camadas: no ``orderId`` da trava do gateway (3A), na auditoria
    da contenção do endpoint (2B) e no recibo do provedor de identidade (3B). Repetir o pedido com o mesmo ``order_id``
    e o mesmo conteúdo devolve esta ordem; conteúdo diferente é recusado. ``sequence`` cresce por cliente;
    ``revision`` cresce a cada nova preparação antes da autorização. ``digest`` resume o que o aprovador vê (alvos,
    ações permitidas, simulações e evidência); a autorização (quatro olhos) grava ``approved_digest`` e a ``signature``
    (HMAC da plataforma sobre o resumo, o aprovador e a hora), conferida antes de cada execução. ``kind = release`` é a
    nova ordem que libera as restrições de outra (``releases_id``): expirar nunca libera nada sozinho."""

    __tablename__ = "ai_response_order"
    __table_args__ = (
        UniqueConstraint("order_id", name="uq_ai_response_order_order_id"),
        UniqueConstraint("tenant_id", "sequence", name="uq_ai_response_order_sequence"),
        CheckConstraint("kind in ('contain','release')", name="ck_ai_response_order_kind"),
        Index("ix_ai_response_order_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    order_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    releases_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_response_order.id", ondelete="SET NULL"))
    sequence: Mapped[int] = mapped_column(Integer)
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    source: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    reason: Mapped[str] = mapped_column(Text)
    request: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    digest: Mapped[str | None] = mapped_column(String(64))
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None]
    approval_expires_at: Mapped[datetime | None]
    approved_digest: Mapped[str | None] = mapped_column(String(64))
    signature: Mapped[str | None] = mapped_column(String(64))
    executed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    executed_at: Mapped[datetime | None]
    cancelled_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    cancelled_at: Mapped[datetime | None]


class AiResponseLayer(Base):
    """Uma camada da ordem central: ``gateway`` (a trava da 3A, ``gateway_lock_id``), ``endpoint`` (a contenção da
    2B, ``containment_order_id``, sem fluxo duplicado) ou ``identity`` (a ação no provedor pela interface da 3B). O
    estado do gateway e do endpoint é derivado das ações dessas ordens; o da identidade é o recibo do provedor
    (``identity_state``: ``pending``, ``accepted``, ``confirmed``, ``failed``, ``expired`` ou ``unsupported``), que só
    vira ``confirmed`` depois de reler o objeto no provedor. ``required = false`` marca a camada sem suporte, que não
    entra na confirmação global (aparece no que **não** será tocado)."""

    __tablename__ = "ai_response_layer"
    __table_args__ = (
        UniqueConstraint("order_pk", "layer", name="uq_ai_response_layer"),
        CheckConstraint("layer in ('gateway','endpoint','identity')", name="ck_ai_response_layer_layer"),
        Index("ix_ai_response_layer_tenant", "tenant_id"),
        Index("ix_ai_response_layer_lock", "gateway_lock_id"),
        Index("ix_ai_response_layer_containment", "containment_order_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    order_pk: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_response_order.id", ondelete="CASCADE"))
    layer: Mapped[str] = mapped_column(String(16))
    required: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    target: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    allowed_actions: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")
    preview: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    unsupported_code: Mapped[str | None] = mapped_column(String(64))
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))
    containment_order_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ai_containment_order.id", ondelete="SET NULL")
    )
    gateway_lock_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_gateway_lock.id", ondelete="SET NULL"))
    connector_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_connector.id", ondelete="SET NULL"))
    identity_state: Mapped[str | None] = mapped_column(String(16))
    provider_request_id: Mapped[str | None] = mapped_column(String(128))
    confirmed_by: Mapped[str | None] = mapped_column(String(256))
    residual_validity: Mapped[str | None] = mapped_column(String(16))
    still_possible: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")
    error_code: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(String(512))
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    started_at: Mapped[datetime | None]
    accepted_at: Mapped[datetime | None]
    checked_at: Mapped[datetime | None]
    confirmed_at: Mapped[datetime | None]
    latency_ms: Mapped[int | None] = mapped_column(Integer)


# --- confiança no exec (fase 4B; openedr/exec_trust.py, migration 0083) -----------------------------------------------


class ExecTrustProposal(Base):
    """O perfil proposto do aprendizado (contrato do agente ``confianca-exec.md`` §4.3): a plataforma dobra o conjunto
    aprendido (``exec_trust_learned``), calcula a mesma proposta do agente e monta a nova revisão ``app_control`` v3 com
    ``profile: strict`` sobre a vigente (``base_rev``). ``digest`` resume o documento e o diff que o aprovador vê; a
    aprovação (quatro olhos: quem propõe não aprova) confere o resumo e a revisão base e publica uma **nova revisão
    assinada** pelo caminho normal da política (``policy_id``). Nada é aplicado sozinho."""

    __tablename__ = "exec_trust_proposal"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence", name="uq_exec_trust_proposal_sequence"),
        CheckConstraint(
            "status in ('pending','published','rejected','superseded')", name="ck_exec_trust_proposal_status"
        ),
        Index("ix_exec_trust_proposal_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    sequence: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    base_rev: Mapped[str | None] = mapped_column(String(64))
    new_rev: Mapped[str] = mapped_column(String(64))
    document: Mapped[dict[str, Any]] = mapped_column(JSONB)
    diff: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    source: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    digest: Mapped[str] = mapped_column(String(64))
    comment: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_governance_policy.id", ondelete="SET NULL"))


class ExecTrustException(Base):
    """Uma exceção temporária ao perfil e ao padrão (contrato ``confianca-exec.md`` §5): pedido com justificativa,
    escopo e validade (30 dias por padrão, 90 no máximo, contados da aprovação), aprovado por outra pessoa (quatro
    olhos), publicado numa nova revisão assinada (``policy_rev``) e retirado por revogação ou vencimento. O documento
    da política só leva exceções que constam aqui aprovadas (``exec_trust.check_document_exceptions``)."""

    __tablename__ = "exec_trust_exception"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence", name="uq_exec_trust_exception_sequence"),
        UniqueConstraint("tenant_id", "exception_id", name="uq_exec_trust_exception_id"),
        CheckConstraint(
            "status in ('pending','approved','rejected','cancelled','revoked')", name="ck_exec_trust_exception_status"
        ),
        CheckConstraint("valid_days between 1 and 90", name="ck_exec_trust_exception_days"),
        Index("ix_exec_trust_exception_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    sequence: Mapped[int] = mapped_column(Integer)
    exception_id: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    match: Mapped[dict[str, Any]] = mapped_column(JSONB)
    uids: Mapped[list[int] | None] = mapped_column(JSONB)
    reason: Mapped[str] = mapped_column(Text)
    ticket: Mapped[str | None] = mapped_column(String(64))
    valid_days: Mapped[int] = mapped_column(Integer)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    requested_by_name: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    decided_by_name: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime | None]
    policy_rev: Mapped[str | None] = mapped_column(String(64))
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    revoked_at: Mapped[datetime | None]
    revoked_rev: Mapped[str | None] = mapped_column(String(64))


# --- cadeia de suprimentos de IA (fase 5; openedr/ai_supply_chain.py, migration 0084) ------------------------------


class AiSupplyAssessment(Base):
    """Reavaliação aberta por uma mudança de ativo de IA ou de ferramenta MCP (contrato do agente
    ``cadeia-suprimentos-ia.md`` §5). ``source_event`` é o ``event_id`` da linha do data lake que a abriu (uma por
    evento: a sincronização é idempotente). ``subject_key`` é o ``asset_id`` do agente ou
    ``tool:<servidor>/<ferramenta>``. ``changed`` são os aspectos (``dependency``, ``permissions``, ``content``...) ou
    os campos da identidade da ferramenta (``description``, ``inputSchema``...). As listas ``invalidated_approvals``,
    ``incompatible_exceptions`` e ``impacted_sessions`` são o que a mudança atingiu, calculado quando a avaliação abre.
    Uma avaliação nova do mesmo sujeito substitui (``superseded``) a aberta anterior."""

    __tablename__ = "ai_supply_assessment"
    __table_args__ = (
        UniqueConstraint("tenant_id", "source_event", name="uq_ai_supply_assessment_event"),
        CheckConstraint("subject_type in ('asset','tool')", name="ck_ai_supply_assessment_subject"),
        CheckConstraint(
            "status in ('open','accepted','accepted_with_exception','rejected','superseded')",
            name="ck_ai_supply_assessment_status",
        ),
        Index("ix_ai_supply_assessment_subject", "tenant_id", "device_id", "subject_key"),
        Index("ix_ai_supply_assessment_tenant_opened", "tenant_id", "opened_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"))
    source_event: Mapped[str] = mapped_column(String(80))
    subject_type: Mapped[str] = mapped_column(String(8))
    subject_key: Mapped[str] = mapped_column(String(600))
    asset_type: Mapped[str | None] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(256), default="")
    server: Mapped[str | None] = mapped_column(String(64))
    tool: Mapped[str | None] = mapped_column(String(128))
    trigger: Mapped[str] = mapped_column(String(32))
    changed: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    previous_fingerprint: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str | None] = mapped_column(String(128))
    risk: Mapped[str] = mapped_column(String(8), default="")
    identity: Mapped[str] = mapped_column(String(16), default="")
    signals: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    analysis: Mapped[str] = mapped_column(String(16), default="")
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    invalidated_approvals: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    incompatible_exceptions: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    impacted_sessions: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    sessions_tracked: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="open")
    observed_at: Mapped[datetime]
    opened_at: Mapped[datetime] = mapped_column(default=utc_now)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)
    valid_until: Mapped[datetime | None]


class AiControlMapping(Base):
    """Escopo, exceções, responsável e validade de um controle do catálogo de mapeamento (``ai_supply_chain.CONTROLS``)
    no cliente. O catálogo é código e versionado; esta linha é o que o cliente declarou sobre ele. Não certifica
    conformidade."""

    __tablename__ = "ai_control_mapping"
    __table_args__ = (UniqueConstraint("tenant_id", "control_id", name="uq_ai_control_mapping"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    control_id: Mapped[str] = mapped_column(String(64))
    scope: Mapped[str | None] = mapped_column(Text)
    exceptions: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(128))
    valid_until: Mapped[datetime | None]
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class BrowserDataPolicy(Base):
    """Política do navegador e dados da governança de IA (fase 4A; openedr/browser_data.py, migration 0085;
    contrato do agente ``navegador-rede-dados.md`` §2). Uma linha por revisão salva: a vigente é a mais recente.
    ``document`` é o documento ``openedr.browser-data-policy/v1`` inteiro, já validado pelo esquema estrito da
    extensão (``browser_data_policy.validate``). Não vai ao agente: a gestão do navegador entrega (§10)."""

    __tablename__ = "browser_data_policy"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rev", name="uq_browser_data_policy_rev"),
        Index("ix_browser_data_policy_tenant_created", "tenant_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    rev: Mapped[str] = mapped_column(String(64))
    document: Mapped[dict[str, Any]]
    comment: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)


class BrowserIngestToken(Base):
    """Token de ingestão da extensão gerenciada (fase 4A, §7): só ``POST /api/ext/browser/events`` da organização.
    Guardado só como ``sha256``; o texto aparece uma vez, na emissão. Girar dá ao anterior ``expires_at`` (o prazo
    para redistribuir a política) e ``revoked_at`` corta na hora."""

    __tablename__ = "browser_ingest_token"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_browser_ingest_token_hash"),
        Index("ix_browser_ingest_token_tenant", "tenant_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    token_hash: Mapped[str] = mapped_column(String(64))
    prefix: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]


class BrowserInstallation(Base):
    """Uma instalação da extensão (perfil de navegador) que já relatou (fase 4A, §6/§7): o último batimento e o que
    ele disse. ``install_id`` é o UUID aleatório do perfil; ``device_ref`` vem da variável do MDM e liga ao dispositivo
    pelo nome quando casa (``device_id``). A cobertura é derivada do batimento e da data (``browser_data_policy
    .coverage_state``): extensão desligada não relata, ela some."""

    __tablename__ = "browser_installation"
    __table_args__ = (
        UniqueConstraint("tenant_id", "install_id", name="uq_browser_installation"),
        Index("ix_browser_installation_device", "device_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id"))
    install_id: Mapped[str] = mapped_column(String(64))
    device_ref: Mapped[str | None] = mapped_column(String(128))
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"))
    browser: Mapped[str] = mapped_column(String(32))
    browser_version: Mapped[str | None] = mapped_column(String(32))
    managed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    extension_version: Mapped[str | None] = mapped_column(String(32))
    policy_rev: Mapped[str | None] = mapped_column(String(64))
    mode: Mapped[str | None] = mapped_column(String(16))
    reported_state: Mapped[str | None] = mapped_column(String(32))
    state_reason: Mapped[str | None] = mapped_column(String(128))
    catalog_rev: Mapped[str | None] = mapped_column(String(64))
    heartbeat_s: Mapped[int] = mapped_column(Integer, default=300, server_default="300")
    dropped: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    allowed: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    accounts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    first_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(default=utc_now)
    last_heartbeat_at: Mapped[datetime | None]


class AiContentGrant(Base):
    """A permissão ``ai_content:view`` de um usuário (investigação de conversas com IA, migração 0086): ver o conteúdo
    das conversas. Nenhum papel a tem por padrão; um administrador concede com motivo e validade e revoga."""

    __tablename__ = "ai_content_grant"
    __table_args__ = (Index("ix_ai_content_grant_user", "tenant_id", "user_id"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"))
    reason: Mapped[str] = mapped_column(String(500))
    granted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    granted_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))


class AiContentAccess(Base):
    """Uma justificativa de acesso ao conteúdo (abrir sessão, buscar, exportar), válida até ``expires_at``."""

    __tablename__ = "ai_content_access"
    __table_args__ = (Index("ix_ai_content_access_recent", "tenant_id", "created_at"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    scope: Mapped[str] = mapped_column(String(16))
    session_key: Mapped[str | None] = mapped_column(String(64))
    query: Mapped[str | None] = mapped_column(String(256))
    justification: Mapped[str] = mapped_column(String(500))
    ip: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    expires_at: Mapped[datetime]


class AiConversationSettings(Base):
    """A retenção do conteúdo das conversas da organização (sem linha: o padrão, 90 dias)."""

    __tablename__ = "ai_conversation_settings"
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), primary_key=True)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, server_default="90")
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utc_now)


class AiContentJob(Base):
    """Exclusão por titular (``erase_subject``) ou redução da retenção (``retention``) no armazenamento de conteúdo,
    executada pelo gateway (que tem a credencial de escrita do data lake)."""

    __tablename__ = "ai_content_job"
    __table_args__ = (Index("ix_ai_content_job_pending", "state", "requested_at"),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    subject: Mapped[str | None] = mapped_column(String(254))
    retention_days: Mapped[int | None] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(500))
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    requested_at: Mapped[datetime] = mapped_column(default=utc_now)
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    error: Mapped[str | None] = mapped_column(String(256))
    executed_at: Mapped[datetime | None]
