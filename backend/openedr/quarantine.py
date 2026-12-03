"""Quarantine inventory of a device, derived from what the agent reports (it has no inventory feed).

The on-access engine emits an ``av_events`` row ``kind=clean`` when it moves a file into its vault
(``succeeded=true`` and a ``quarantine_id``) and ``kind=restore`` when a file leaves it back to its
place (an operator ``QuarantineRestore`` or a rescan that no longer flags it). ``QuarantineDelete`` and
the vault's own purge emit nothing (02_fanotify_on_access/response_actions.rs), so a delete is known
only from the platform's own succeeded ``QuarantineDelete`` action, and an auto-purge not at all.

inventory = clean (succeeded) − restore (succeeded) − succeeded QuarantineRestore/QuarantineDelete actions

The state of each file is decided in ClickHouse by its LAST successful clean/restore event, whatever
the number of events: the answer is bounded by the number of distinct quarantine ids, newest first,
and says so when it had to leave the oldest ones out (``truncated``).

Two views: :func:`build` is one device's vault (what is in it now), :func:`fleet` the tenant's files that went
through a vault in the window, with their state (``in_vault``, ``restored``, ``deleted``), the device and the
detection that reported them (``GET /api/quarantine``, the console's "Quarentena").

What the agent keeps in the vault object but does not send (segark-edr-agent ``QuarantineVault``: owner uid/gid,
mode, mtime/atime, size, SELinux label) never reaches the platform: ``av_events`` carries path, hashes and the
threat only. Showing them needs the contract change proposed in the agent's ADR on quarantine and evidence.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from openedr import clickhouse
from openedr.models import TERMINAL_ACTION_STATES, Action, ActionState
from openedr.search import Query, clickhouse_db
from openedr.timeutil import iso, to_utc, utc_now

MAX_ITEMS = 5000  # distinct quarantine ids per answer
KINDS = ("QuarantineRestore", "QuarantineDelete")


def vault_states(
    tenant_id: str, device_id: str | None, days: int, quarantine_id: str | None = None
) -> tuple[list[dict[str, Any]], bool]:
    """Per (device, quarantine id) seen in the window: the kind of its last successful event (``clean`` = in the
    vault, ``restore`` = back on disk), the details of its last ``clean`` and when (and by what) it was last
    restored; newest first. ``device_id=None``: every device of the tenant. ``True`` as the second value when more
    ids exist than ``MAX_ITEMS`` (the oldest are left out)."""
    q = Query(tenant_id)
    if device_id is not None:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if quarantine_id is not None:
        q.where.append(f"columns['quarantine_id'] = {q.bind(quarantine_id, 'String')}")
    q.where += [
        "feed = 'av_events'",
        "columns['kind'] IN ('clean', 'restore')",
        "columns['succeeded'] = 'true'",
        "columns['quarantine_id'] != ''",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}",
    ]
    order = "(observed_at, received_at, event_id)"  # the agent's time, then arrival, then a stable tie-break
    sql = (
        "SELECT device_id, columns['quarantine_id'] AS qid, "  # noqa: S608
        f"argMax(columns['kind'], {order}) AS last_kind, max(observed_at) AS last_at, "
        f"countIf(columns['kind'] = 'clean') > 0 AS has_clean, "
        f"argMaxIf(columns, {order}, columns['kind'] = 'clean') AS clean_columns, "
        f"maxIf(observed_at, columns['kind'] = 'clean') AS clean_at, "
        f"argMaxIf(event_id, {order}, columns['kind'] = 'clean') AS clean_event, "
        f"maxIf(observed_at, columns['kind'] = 'restore') AS restore_at, "
        f"argMaxIf(columns['trigger'], {order}, columns['kind'] = 'restore') AS restore_trigger "
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY device_id, qid ORDER BY last_at DESC, qid LIMIT {MAX_ITEMS + 1}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    states = []
    for row in result.result_rows:
        dev, qid, last_kind, _last_at, has_clean, clean_columns, clean_at, clean_event, restore_at, trigger = row
        # Without a ``clean`` row in the window (quarantined before it, restored inside) the ``argMaxIf`` columns hold
        # the type's default: ``event_id`` is a ``FixedString(64)`` of NUL bytes, which PostgreSQL refuses in text.
        if isinstance(clean_event, bytes):
            clean_event = clean_event.decode()
        clean_event = str(clean_event).rstrip("\x00") if has_clean else ""
        states.append(
            {
                "device_id": str(dev),
                "quarantine_id": qid,
                "last_kind": last_kind,
                "has_clean": bool(has_clean),
                "columns": dict(clean_columns),
                # clickhouse_connect returns naive datetimes holding UTC values
                "quarantined_at": clean_at.replace(tzinfo=UTC) if clean_at.tzinfo is None else clean_at,
                "event_id": clean_event,
                "restored_at": _utc(restore_at) if last_kind == "restore" else None,
                "restore_trigger": str(trigger or "") if last_kind == "restore" else "",
            }
        )
    return states[:MAX_ITEMS], len(states) > MAX_ITEMS


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


STATES = ("in_vault", "restored", "deleted")


def fleet(
    states: list[dict[str, Any]],
    actions: list[Action],
    hostnames: dict[str, str],
    alerts: dict[tuple[str, str], str],
) -> list[dict[str, Any]]:
    """Pure: every file that went through a vault in the window, newest first, with its state.

    ``restored`` comes from the agent's ``restore`` event (an operator's ``QuarantineRestore`` or the rescan that
    no longer flags the file: ``restored_by`` says which when the agent named it) or from a succeeded restore action;
    ``deleted`` only from a succeeded ``QuarantineDelete`` (the agent emits nothing). ``alerts`` maps
    ``(device_id, clean event id)`` to the detection that reported the quarantine."""
    by_file: dict[tuple[str, str], list[Action]] = {}
    for action in sorted(actions, key=lambda a: a.created_at):
        by_file.setdefault((str(action.device_id), str(action.payload.get("quarantineId", ""))), []).append(action)
    items: list[dict[str, Any]] = []
    for st in states:
        qid, dev = st["quarantine_id"], st["device_id"]
        if not qid or not st["has_clean"]:
            continue  # restored, but quarantined before the window: the file's details are not in it
        c = st["columns"]
        state, state_at, restored_by = "in_vault", None, ""
        if st["last_kind"] == "restore":
            state, state_at = "restored", st["restored_at"]
            restored_by = st.get("restore_trigger") or ""
        pending = None
        for action in by_file.get((dev, qid), []):
            done_at = to_utc(action.completed_at or action.created_at)
            if action.state == ActionState.SUCCEEDED.value and (state_at is None or done_at > state_at):
                state = "deleted" if action.kind == "QuarantineDelete" else "restored"
                state_at, restored_by = done_at, "action" if action.kind == "QuarantineRestore" else restored_by
            elif action.state not in {s.value for s in TERMINAL_ACTION_STATES}:
                pending = {"id": str(action.id), "kind": action.kind, "state": action.state}
        items.append(
            {
                "device_id": dev,
                "hostname": hostnames.get(dev, ""),
                "quarantine_id": qid,
                "state": state,
                "state_at": iso(state_at) if state_at else None,
                "restored_by": restored_by if state == "restored" else "",
                "threat_name": c.get("threat_name", ""),
                "threat_type": c.get("threat_type", ""),
                "path": c.get("path", ""),
                "sha256": c.get("sha256", ""),
                "trigger": c.get("trigger", ""),
                "quarantined_at": iso(st["quarantined_at"]),
                "event_id": st["event_id"],
                # The alert's external id is the agent's own event id (``alerts._from_av``), the row's when absent.
                "alert_id": alerts.get((dev, c.get("event_id") or st["event_id"])),
                "pending_action": pending if state == "in_vault" else None,
            }
        )
    items.sort(key=lambda i: i["quarantined_at"] or "", reverse=True)
    return items


def build(
    states: list[dict[str, Any]], actions: list[Action], window_days: int, truncated: bool = False
) -> dict[str, Any]:
    """Pure: the inventory from the per-file states (``vault_states``) and the device's quarantine actions."""
    vault: dict[str, dict[str, Any]] = {}
    restored = 0
    for st in states:
        qid = st["quarantine_id"]
        if not qid or not st["has_clean"]:
            continue  # restored, but quarantined before the window: nothing to show
        if st["last_kind"] == "restore":
            restored += 1
            continue
        c = st["columns"]
        at: datetime = st["quarantined_at"]
        vault[qid] = {
            "quarantine_id": qid,
            "threat_name": c.get("threat_name", ""),
            "threat_type": c.get("threat_type", ""),
            "path": c.get("path", ""),
            "sha256": c.get("sha256", ""),
            "correlation_id": c.get("correlation_id", ""),
            "quarantined_at": iso(at),
            "event_id": st["event_id"],
            "pending_action": None,
        }
    deleted = 0
    for action in sorted(actions, key=lambda a: a.created_at):
        qid = str(action.payload.get("quarantineId", ""))
        item = vault.get(qid)
        if item is None:
            continue
        if action.state == ActionState.SUCCEEDED.value:
            vault.pop(qid)
            if action.kind == "QuarantineDelete":
                deleted += 1
            else:
                restored += 1
        elif action.state not in {s.value for s in TERMINAL_ACTION_STATES}:
            item["pending_action"] = {"id": str(action.id), "kind": action.kind, "state": action.state}
    items = sorted(vault.values(), key=lambda i: i["quarantined_at"] or "", reverse=True)
    return {
        "items": items,
        "window_days": window_days,
        "removed": {"restored": restored, "deleted": deleted},
        "truncated": truncated,  # more files than MAX_ITEMS in the window: the oldest were left out
    }
