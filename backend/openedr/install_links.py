"""Install links and agent releases: rules shared by the management API and the agent-gateway."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.agent_release import (
    ARCHES,
    TARGETS,
    WINDOWS_TARGET,
    antimalware,
    msi_stored_name,
    release_dir,
    stored_name,
    version_key,
)
from openedr.credentials import hash_credential
from openedr.install_script import LINK_PREFIX, SECRET_RE, ReleaseRef
from openedr.models import AgentRelease, AgentReleaseSelection, EnrollmentToken, InstallLink, Tenant
from openedr.timeutil import to_utc
from openedr.updates import package_dir

ACTIVE = "active"
CHANNELS = ("stable", "beta")
MODES = ("latest", "n_minus_1", "pinned")


def secret_digest(secret: str) -> str | None:
    """Digest of a well-formed link secret (``oil_`` + 43 url-safe characters), else None."""
    prefix, _, body = secret.partition("_")
    if prefix != LINK_PREFIX or not SECRET_RE.match(body):
        return None
    return hash_credential(secret)


def link_status(link: InstallLink, token: EnrollmentToken | None, tenant: Tenant | None, now: datetime) -> str:
    """``active`` or why the link no longer serves scripts. The gateway answers the same 404 for
    every non-active state; only the console shows the reason."""
    if link.revoked_at is not None:
        return "revoked"
    if to_utc(link.expires_at) <= now:
        return "expired"
    if link.max_uses is not None and link.uses >= link.max_uses:
        return "exhausted"
    if token is None or token.revoked_at is not None:
        return "token_revoked"
    if token.expires_at is not None and to_utc(token.expires_at) <= now:
        return "token_expired"
    if token.max_uses is not None and token.uses >= token.max_uses:
        return "token_exhausted"
    if tenant is None or tenant.disabled_at is not None:
        return "tenant_disabled"
    return ACTIVE


@dataclass
class Selection:
    """The effective selection of one architecture: its settings (a row, or the defaults) and the
    release they resolve to, with notes for the console (``pinned_withdrawn``, ``n_minus_1_unavailable``,
    ``pinned_missing``, ``awaiting_promotion``)."""

    arch: str
    channel: str = "stable"
    mode: str = "latest"
    release_id: uuid.UUID | None = None
    auto_promote: bool = False
    configured: bool = False
    updated_by: uuid.UUID | None = None
    updated_at: datetime | None = None
    release: AgentRelease | None = None
    notes: list[str] = field(default_factory=list)


def in_channel(release: AgentRelease, channel: str) -> bool:
    """``stable`` takes stable releases; ``beta`` takes the newest of beta AND stable (a beta host
    never stays behind a newer stable)."""
    return channel == "beta" or release.channel == "stable"


def _resolve(sel: Selection, rows: list[AgentRelease]) -> None:
    usable = [r for r in rows if r.withdrawn_at is None]
    candidates = sorted(
        (r for r in usable if r.promoted_at is not None and in_channel(r, sel.channel)),
        key=lambda r: version_key(r.version),
        reverse=True,
    )
    if sel.mode == "pinned":
        pinned = next((r for r in rows if r.id == sel.release_id), None)
        if pinned is None:
            sel.notes.append("pinned_missing")
        elif pinned.withdrawn_at is None:
            sel.release = pinned
        else:
            # Withdrawal is the kill switch: roll back below the pinned version, never forward past it.
            sel.notes.append("pinned_withdrawn")
            floor = version_key(pinned.version)
            sel.release = next((r for r in candidates if version_key(r.version) < floor), None)
    elif sel.mode == "n_minus_1":
        if len(candidates) >= 2:
            sel.release = candidates[1]
        else:
            sel.notes.append("n_minus_1_unavailable")
            sel.release = candidates[0] if candidates else None
    else:
        sel.release = candidates[0] if candidates else None
    if sel.mode == "pinned":
        return
    if sel.release is not None:
        current = version_key(sel.release.version)
        if any(
            r.promoted_at is None and in_channel(r, sel.channel) and version_key(r.version) > current for r in usable
        ):
            sel.notes.append("awaiting_promotion")
    elif any(r.promoted_at is None and in_channel(r, sel.channel) for r in usable):
        sel.notes.append("awaiting_promotion")


def selections(db: Session, *, default_auto_promote: bool = False) -> dict[str, Selection]:
    """Per architecture, the effective selection and the release it resolves to.

    Candidates are the promoted, non-withdrawn releases of the selection's channel, ordered by their
    signed manifest version (``agent_release.version_key``), never by upload or index order. ``latest``
    takes the newest, ``n_minus_1`` the one before it (the newest when there is only one), ``pinned``
    the chosen release; a withdrawn pin rolls back to the newest candidate below it.

    Keys are release targets: the Linux architectures (``ARCHES``) and ``windows-x86_64``. Everything that
    builds a Linux install script reads only the Linux ones (``active_releases``)."""
    rows_by_arch: dict[str, list[AgentRelease]] = {a: [] for a in TARGETS}
    for row in db.execute(select(AgentRelease)).scalars():
        rows_by_arch.setdefault(row.arch, []).append(row)
    configured = {s.arch: s for s in db.execute(select(AgentReleaseSelection)).scalars()}
    out: dict[str, Selection] = {}
    for arch in sorted(rows_by_arch):
        row = configured.get(arch)
        sel = (
            Selection(
                arch=arch,
                channel=row.channel,
                mode=row.mode,
                release_id=row.release_id,
                auto_promote=row.auto_promote,
                configured=True,
                updated_by=row.updated_by,
                updated_at=row.updated_at,
            )
            if row is not None
            else Selection(arch=arch, auto_promote=default_auto_promote)
        )
        _resolve(sel, rows_by_arch[arch])
        out[arch] = sel
    return out


_NOTE_GAPS = {
    "pinned_withdrawn": (
        "warning",
        "the pinned {arch} release was withdrawn: install scripts roll back to the newest release below it",
    ),
    "pinned_missing": ("warning", "the pinned {arch} release no longer exists: no {arch} release is offered"),
    "n_minus_1_unavailable": (
        "info",
        "N-1 for {arch}: there is no previous release in the channel yet, the newest one is used",
    ),
    "awaiting_promotion": ("info", "a newer {arch} release was imported and waits for promotion"),
}


def selection_gaps(sels: dict[str, Selection]) -> list[dict[str, str]]:
    """Readiness notes about the selection, for GET /api/install/status (code ``release_<note>``)."""
    out = []
    for arch in sorted(sels):
        for note in sels[arch].notes:
            severity, message = _NOTE_GAPS[note]
            out.append({"code": f"release_{note}", "severity": severity, "message": message.format(arch=arch)})
    return out


def active_releases(db: Session) -> list[AgentRelease]:
    """Per LINUX architecture, the release install scripts use (the selection; see ``selections``). The single
    choke point for the gateway script, the full installer, link creation and the console status. Never a
    Windows release: see ``windows_release``."""
    chosen = selections(db)
    return [chosen[a].release for a in sorted(chosen) if a in ARCHES and chosen[a].release is not None]  # type: ignore[misc]


def windows_release(db: Session) -> AgentRelease | None:
    """The release the ``windows-x86_64`` selection resolves to (None when there is none)."""
    return selections(db)[WINDOWS_TARGET].release


def release_ref(r: AgentRelease) -> ReleaseRef:
    etc = (r.contents or {}).get("etc", [])
    av = antimalware(r.contents)
    return ReleaseRef(
        arch=r.arch,
        version=r.version,
        sha256=r.sha256,
        size=r.size,
        installer_sha256=r.installer_sha256,
        release_key=r.release_key,
        mode=r.mode,
        has_rules="rules.yaml" in etc,
        has_av=av.enabled,
        av_content=av.label(),
    )


def release_file(sha256: str) -> Path:
    return release_dir(package_dir()) / stored_name(sha256)


def msi_file(sha256: str) -> Path:
    """The stored Windows MSI (``AgentRelease.msi_sha256``)."""
    return release_dir(package_dir()) / msi_stored_name(sha256)


def parse_uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except ValueError:
        return None
