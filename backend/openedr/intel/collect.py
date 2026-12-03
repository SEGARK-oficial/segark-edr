"""Automatic, selective sample collection (SEGARK Labs phase 1, contract C2 of ``segark-labs``
``docs/contratos/fase1.md``; docs/features/intel-sharing.md).

Run by the exporter, inside its cycle, for a tenant at level >= 2, when ``OPENEDR_INTEL_AUTO_COLLECT_ENABLED`` is on.
For each NEW antimalware alert (``detection``/``av``, raised in the last ``OPENEDR_INTEL_AUTO_COLLECT_WINDOW_S`` and
after the consent) with a SHA-256, not closed as a false positive, whose hash has no active allow entry and was not
collected, exported or requested yet in the tenant, it queues ONE response action on the alert's device:

* ``UploadSafestoreFile`` when the alert has the file's quarantine (the vault's immutable copy), else
* ``UploadFile`` with the alert's path and ``expectedSha256``;

both with ``purpose: "sample"`` (contract C1), so the agent applies its compiled limits (type by the bytes, size,
forbidden paths, 20 per hour, the hash checked before sending). Only for a device that announces ``sample_collect``.

Quotas: ``OPENEDR_INTEL_AUTO_COLLECT_PER_HOUR`` per tenant and ``OPENEDR_INTEL_AUTO_COLLECT_PER_DEVICE_HOUR`` per device
(rolling hour). Operator ``system:intel-auto``, a fixed reason, audit ``intel.auto_collect``. Each request is an
``intel_auto_collect`` row; the next cycles follow its action: ``collected`` (the exporter sends the file like any
sample, bound to the alert's device and to after the alert: audit M5 still holds, nothing else changes), ``refused``
(the agent's sample refusals, final for the hash) or ``failed`` (offline, expired, an error or
``sample_rate_limited``: asked again in a later cycle, up to ``MAX_ATTEMPTS`` requests per hash).
"""

import logging
import re
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, exists, func, select
from sqlalchemy.orm import Session

from openedr import audit, file_transfers
from openedr.actions import (
    SAMPLE_PURPOSE,
    agent_payload,
    notify_signer,
    on_created,
    platform_payload_error,
    sample_collect_announced,
    supported_on,
    validate_payload,
)
from openedr.http import ApiError
from openedr.intel.samples import SAMPLE_KINDS, SKIP_PREFIX
from openedr.logs import log_event
from openedr.models import (
    TERMINAL_ACTION_STATES,
    Action,
    ActionEvent,
    ActionState,
    Alert,
    Device,
    DeviceState,
    FileTransfer,
    HashListEntry,
    IntelAutoCollect,
    IntelExport,
    IntelSharing,
)
from openedr.settings import Settings
from openedr.timeutil import to_utc, utc_now

log = logging.getLogger("openedr.intel.collect")
ACTOR = "system:intel-auto"
AUDIT_ACTOR = "intel-auto"
REASON = "Coleta automática de amostra para análise da SEGARK (compartilhamento de inteligência nível 2)"
MAX_ATTEMPTS = 3  # failed requests (offline, expired) of one hash before the platform gives up on it
ALERTS_PER_CYCLE = 500  # newest alerts looked at per tenant and cycle
ACTION_TTL = timedelta(seconds=900)  # the signer's longest envelope; the upload URL lives as long
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# The agent's sample refusals (C1) that are final for the hash: asking again would get the same answer. The fifth,
# ``sample_rate_limited`` (the agent's 20 per hour), is a ``failed`` request: a later cycle asks again.
REFUSALS = ("sample_type_refused", "sample_path_refused", "sample_hash_mismatch", "sample_too_large")
# Detections that name no file on disk (Windows memory/boot scans).
NO_FILE_TARGETS = ("memory", "process", "boot")


def _refusal(action: Action) -> str | None:
    """The agent's C1 refusal code, wherever its result put it (``action_result`` reason/message, ack summary)."""
    r = action.result or {}
    text = " ".join(str(r.get(k) or "") for k in ("result_reason", "result_message", "summary"))
    return next((code for code in REFUSALS if code in text), None)


def sync(db: Session, tenant_id: uuid.UUID) -> None:
    """Close the requests whose action ended."""
    now = utc_now()
    terminal = {s.value for s in TERMINAL_ACTION_STATES}
    for row in db.execute(
        select(IntelAutoCollect).where(IntelAutoCollect.tenant_id == tenant_id, IntelAutoCollect.state == "requested")
    ).scalars():
        action = db.get(Action, row.action_id) if row.action_id else None
        if action is not None and action.state not in terminal:
            continue
        if action is None:
            row.state, row.error = "failed", "ação removida"
        elif action.state == ActionState.SUCCEEDED.value:
            row.state, row.error = "collected", None
        elif (code := _refusal(action)) is not None:
            row.state, row.error = "refused", code
        else:
            reason = str((action.result or {}).get("result_reason") or "")[:120]
            row.state, row.error = "failed", (f"{action.state}: {reason}" if reason else action.state)[:200]
        row.updated_at = now
    db.flush()  # the sessions do not autoflush: the quota and dedup queries below read these states


def _summary(alert: Alert) -> dict[str, Any]:
    return alert.summary if isinstance(alert.summary, dict) else {}


def _quarantined(alert: Alert) -> str | None:
    """The vault id of the alert's file, when the agent quarantined it (``av_events kind=clean``, succeeded)."""
    s = _summary(alert)
    qid = str(s.get("quarantine_id") or "")
    if alert.source == "av" and s.get("kind") == "clean" and s.get("succeeded") == "true" and qid:
        return qid
    return None


def _path(alert: Alert) -> str | None:
    s = _summary(alert)
    for key in ("path", "target_path", "exe"):
        value = s.get(key)
        if isinstance(value, str) and value.startswith("/"):
            return value
    return None


def _candidate(alert: Alert) -> str | None:
    s = _summary(alert)
    sha = str(s.get("sha256") or "")
    if not SHA256_RE.match(sha) or s.get("trigger") == "amsi" or s.get("target_kind") in NO_FILE_TARGETS:
        return None  # AMSI hashes name script buffers, not files
    return sha


def _settled(db: Session, tenant_id: uuid.UUID, hashes: list[str]) -> set[str]:
    """Hashes nothing should be asked for: an active allow entry, already exported (or looked at and skipped),
    a usable copy already on the platform (bound to an alert of its device, after it: what the exporter sends), or a
    request that is open, done, refused or out of attempts."""
    if not hashes:
        return set()
    out = set(
        db.execute(
            select(HashListEntry.sha256).where(
                HashListEntry.tenant_id == tenant_id,
                HashListEntry.sha256.in_(hashes),
                HashListEntry.list == "allow",
                HashListEntry.state == "active",
            )
        ).scalars()
    )
    out |= set(
        db.execute(
            select(IntelExport.sample_sha256).where(
                IntelExport.tenant_id == tenant_id,
                IntelExport.kind == "sample",
                IntelExport.sample_sha256.in_(hashes),
                (IntelExport.state != "discarded") | IntelExport.error.startswith(SKIP_PREFIX),
            )
        ).scalars()
    )
    bound = exists().where(
        Alert.tenant_id == tenant_id,
        Alert.deleted_at.is_(None),
        Alert.source.in_(("detection", "av")),
        Alert.summary["sha256"].astext == FileTransfer.sha256,
        Alert.status != "false_positive",
        Alert.device_id == FileTransfer.device_id,
        FileTransfer.created_at >= Alert.created_at,
    )
    out |= set(
        db.execute(
            select(FileTransfer.sha256).where(
                FileTransfer.tenant_id == tenant_id,
                FileTransfer.sha256.in_(hashes),
                and_(
                    FileTransfer.kind.in_(SAMPLE_KINDS),
                    FileTransfer.state == "stored",
                    FileTransfer.agent_sha256 == FileTransfer.sha256,
                ),
                bound,
            )
        ).scalars()
    )
    for sha, state, n in db.execute(
        select(IntelAutoCollect.sha256, IntelAutoCollect.state, func.count())
        .where(IntelAutoCollect.tenant_id == tenant_id, IntelAutoCollect.sha256.in_(hashes))
        .group_by(IntelAutoCollect.sha256, IntelAutoCollect.state)
    ).all():
        if state != "failed" or n >= MAX_ATTEMPTS:
            out.add(sha)
    return out


def _payload(alert: Alert, sha: str, max_bytes: int) -> tuple[str, dict[str, Any]] | None:
    qid = _quarantined(alert)
    if qid is not None:
        return "UploadSafestoreFile", {
            "guid": qid,
            "authorizeExport": True,
            "justification": REASON,
            "maxSizeBytes": max_bytes,
            "purpose": SAMPLE_PURPOSE,
        }
    path = _path(alert)
    if path is None:
        return None
    return "UploadFile", {
        "sourcePath": path,
        "maxSizeBytes": max_bytes,
        "purpose": SAMPLE_PURPOSE,
        "expectedSha256": sha,
    }


def _request(db: Session, device: Device, alert: Alert, sha: str, kind: str, raw: dict[str, Any]) -> Action:
    payload, _, _ = validate_payload("CORE", kind, raw)
    action = Action(
        tenant_id=device.tenant_id,
        device_id=device.id,
        app_id="CORE",
        kind=kind,
        payload=payload,
        reason=REASON,
        requested_by=None,
        state=ActionState.QUEUED.value,
        expires_at=utc_now() + ACTION_TTL,
    )
    db.add(action)
    db.flush()
    # the single-use upload URL is bound to this action, like any collection (file_transfers.py)
    action.payload = agent_payload("CORE", kind, file_transfers.mint_upload(db, action, payload, None))
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=None,
            to_state=action.state,
            actor=ACTOR,
            detail={"reason": REASON, "intel_auto_collect": True, "alert": str(alert.id)},
        )
    )
    on_created(db, action, device)
    audit.record(
        db,
        action="intel.auto_collect",
        actor_type="system",
        actor_id=AUDIT_ACTOR,
        tenant_id=device.tenant_id,
        target_type="action",
        target_id=str(action.id),
        detail={"device": str(device.id), "kind": f"CORE/{kind}", "sha256": sha, "alert": str(alert.id)},
    )
    db.add(
        IntelAutoCollect(
            tenant_id=device.tenant_id,
            sha256=sha,
            device_id=device.id,
            alert_id=alert.id,
            action_id=action.id,
            kind=kind,
            state="requested",
        )
    )
    return action


def run(db: Session, sharing: IntelSharing, settings: Settings) -> int:
    """One collection pass for the tenant of ``sharing`` (level >= 2, locked by the caller). Returns how many
    actions were queued."""
    tenant_id = sharing.tenant_id
    sync(db, tenant_id)
    if not settings.intel_auto_collect_enabled or sharing.accepted_at is None:
        return 0
    now = utc_now()
    hour = now - timedelta(hours=1)
    used = db.execute(
        select(func.count()).where(
            IntelAutoCollect.tenant_id == tenant_id,
            IntelAutoCollect.created_at > hour,
            IntelAutoCollect.action_id.is_not(None),
        )
    ).scalar_one()
    budget = settings.intel_auto_collect_per_hour - int(used)
    if budget <= 0 or settings.intel_auto_collect_per_device_hour <= 0:
        return 0
    since = max(now - timedelta(seconds=settings.intel_auto_collect_window_s), to_utc(sharing.accepted_at))
    alerts = db.execute(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.source.in_(("detection", "av")),
            Alert.status != "false_positive",
            Alert.created_at >= since,
            Alert.summary["sha256"].astext != "",
        )
        .order_by(Alert.created_at.desc())
        .limit(ALERTS_PER_CYCLE)
    ).scalars()
    # One alert per hash: the newest one with the file's quarantine, else the newest one.
    chosen: dict[str, Alert] = {}
    for a in alerts:
        sha = _candidate(a)
        if sha is None:
            continue
        if sha not in chosen or (_quarantined(a) is not None and _quarantined(chosen[sha]) is None):
            chosen[sha] = a
    settled = _settled(db, tenant_id, list(chosen))
    per_device: dict[uuid.UUID, int] = dict(
        db.execute(
            select(IntelAutoCollect.device_id, func.count())
            .where(
                IntelAutoCollect.tenant_id == tenant_id,
                IntelAutoCollect.created_at > hour,
                IntelAutoCollect.action_id.is_not(None),
            )
            .group_by(IntelAutoCollect.device_id)
        ).all()
    )
    queued = 0
    max_bytes = settings.intel_max_sample_bytes
    for sha, alert in sorted(chosen.items(), key=lambda kv: to_utc(kv[1].created_at), reverse=True):
        if queued >= budget:
            break
        if sha in settled or per_device.get(alert.device_id, 0) >= settings.intel_auto_collect_per_device_hour:
            continue
        device = db.get(Device, alert.device_id)
        if device is None or device.deleted_at is not None or device.state != DeviceState.ACTIVE.value:
            continue
        caps = (device.status_snapshot or {}).get("capabilities") or {}
        if not sample_collect_announced(caps):
            continue  # C1: purpose only to an agent that announces it (an older one refuses unknown fields)
        got = _payload(alert, sha, max_bytes)
        if got is None:
            continue
        kind, raw = got
        if not supported_on(device.os, "CORE", kind, caps):
            continue
        if platform_payload_error(device.os, "CORE", kind, raw, caps):
            continue
        try:
            with db.begin_nested():
                _request(db, device, alert, sha, kind, raw)
        except ApiError as exc:
            if exc.code == "storage_unavailable":  # no OPENEDR_PUBLIC_GATEWAY_URL: nothing can be collected
                log_event(log, logging.WARNING, "intel.auto_collect_unavailable", reason=exc.message)
                break
            log_event(log, logging.INFO, "intel.auto_collect_skipped", tenant_id=str(tenant_id), code=exc.code)
            continue
        queued += 1
        per_device[alert.device_id] = per_device.get(alert.device_id, 0) + 1
    if queued:
        notify_signer(db)
    return queued
