"""Level 1: the metadata records of the files that changed in a window (contract K7).

What changed: a file alert (antimalware detection or AV event with a SHA-256) created or updated, a hash
list entry changed, or a data lake row carrying the agent's ML block (K6). For each such hash the record is
rebuilt from the tenant's current state, field by field from an allow list:

* verdict, threat name/type/source, rule, reputation score: from the newest alert that names a threat;
* ``ml``: the newest block (alert summary, else the data lake), only its five contract fields;
* prevalence: distinct devices that reported the file;
* analyst action: the hash lists (block = ``confirmed``, allow = ``allowed``), else the alerts
  (false positive; resolved as true positive = ``confirmed``; resolved as expected activity = ``allowed``);
* path: generalized (``minimize.generalize_path``); first/last seen: rounded down to the day.

Never copied: host names, users, command lines, the process tree, IPs, alert ids, device ids, the
resolution text. ``minimize.check_record`` refuses whatever still carries personal data.
"""

import json
import re
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.intel import minimize
from openedr.models import Alert, Device, FileTransfer, HashListEntry
from openedr.timeutil import to_utc

LOOKBACK_DAYS = 30  # first consent: how far back the history is shared
MAX_ALERTS_PER_HASH = 200
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ML_FIELDS = ("extractor", "features_b64", "score", "model", "mode")
ML_MODES = ("off", "report", "alert", "block")
EXTENSIONS = {".sh": "sh", ".bash": "sh", ".py": "py", ".php": "php", ".phtml": "php", ".jar": "jar"}
PERSONAL_SUMMARY_KEYS = ("user", "euser", "login_user", "cmdline", "parent_cmdline")


def window_start(cursor: datetime | None, now: datetime) -> datetime:
    return to_utc(cursor) if cursor else now - timedelta(days=LOOKBACK_DAYS)


def _alert_hashes(db: Session, tenant_id: uuid.UUID, since: datetime, until: datetime) -> set[str]:
    sha = Alert.summary["sha256"].astext
    rows = db.execute(
        select(sha)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.source.in_(("detection", "av")),
            sha != "",
            Alert.updated_at >= since,
            Alert.updated_at < until,
        )
        .distinct()
    ).scalars()
    return {h for h in rows if h and SHA256_RE.match(h)}


def _list_hashes(db: Session, tenant_id: uuid.UUID, since: datetime, until: datetime) -> set[str]:
    rows = db.execute(
        select(HashListEntry.sha256).where(
            HashListEntry.tenant_id == tenant_id,
            HashListEntry.updated_at >= since,
            HashListEntry.updated_at < until,
        )
    ).scalars()
    return set(rows)


def lake_ml_rows(tenant_id: uuid.UUID, since: datetime, until: datetime, limit: int = 20000) -> list[tuple]:
    """(sha256, device_id, observed_at, ml) of the data lake rows with an ML block in the window. Raises
    ``ApiError`` (503) when the data lake is down: the caller keeps its cursor and retries."""
    from openedr import clickhouse
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where += [
        "ml != ''",
        "sha256 != ''",
        f"received_at >= {q.bind(since, 'DateTime64(3)')}",
        f"received_at < {q.bind(until, 'DateTime64(3)')}",
    ]
    where = " AND ".join(q.where)
    sql = (
        f"SELECT sha256, device_id, observed_at, ml FROM {clickhouse_db()}.ev_av WHERE {where} "  # noqa: S608
        f"UNION ALL SELECT sha256, device_id, observed_at, ml FROM {clickhouse_db()}.ev_detection WHERE {where} "
        f"LIMIT {int(limit)}"
    )
    return list(clickhouse.tenant_query(str(tenant_id), sql, q.params).result_rows)


def changed_hashes(db: Session, tenant_id: uuid.UUID, since: datetime, until: datetime, lake: list[tuple]) -> set[str]:
    out = _alert_hashes(db, tenant_id, since, until) | _list_hashes(db, tenant_id, since, until)
    out |= {r[0] for r in lake if r[0] and SHA256_RE.match(r[0])}
    return out


def clean_ml(value: Any) -> dict[str, Any] | None:
    """Only the contract's five fields, typed; anything else in the block stays home."""
    if not isinstance(value, dict):
        return None
    out: dict[str, Any] = {}
    ext = value.get("extractor")
    if not isinstance(ext, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,32}", ext):
        return None
    out["extractor"] = ext
    feats = value.get("features_b64")
    out["features_b64"] = feats if isinstance(feats, str) and re.fullmatch(r"[A-Za-z0-9+/=_-]{0,8192}", feats) else ""
    score = value.get("score")
    out["score"] = (
        float(score) if isinstance(score, int | float) and not isinstance(score, bool) and 0 <= score <= 1 else None
    )
    model = value.get("model")
    out["model"] = model if isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", model) else None
    mode = value.get("mode")
    out["mode"] = mode if mode in ML_MODES else "off"
    return out


def _day(dt: datetime | None) -> int | None:
    if dt is None:
        return None
    t = int(to_utc(dt).timestamp())
    return t - t % 86400


def _analyst_action(entry: HashListEntry | None, alerts: list[Alert]) -> str:
    if entry is not None:
        return "confirmed" if entry.list == "block" else "allowed"
    action = "none"
    for a in alerts:
        resolution = (a.resolution or "").strip().lower()
        if a.status == "resolved" and resolution.startswith("verdadeiro positivo"):
            return "confirmed"
        if a.status == "false_positive":
            action = "false_positive"
        elif a.status == "resolved" and resolution.startswith("atividade esperada") and action == "none":
            action = "allowed"
    return action


def _file_type(ml: dict[str, Any] | None, path: str) -> str:
    if ml and ml.get("extractor", "").startswith("elf"):
        return "elf"
    for ext, kind in EXTENSIONS.items():
        if path.lower().endswith(ext):
            return kind
    return ""


def _short(value: Any, pattern: str, limit: int) -> str | None:
    v = str(value or "").strip().lower()[:limit]
    return v if v and re.fullmatch(pattern, v) else None


def build(
    db: Session, tenant_id: uuid.UUID, hashes: set[str], lake: list[tuple]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The records of these hashes and how many were refused per reason (minimization)."""
    if not hashes:
        return [], {}
    shas = sorted(hashes)
    sha_col = Alert.summary["sha256"].astext
    alerts: dict[str, list[Alert]] = defaultdict(list)
    for a in db.execute(
        select(Alert)
        .where(Alert.tenant_id == tenant_id, sha_col.in_(shas), Alert.source.in_(("detection", "av")))
        .order_by(Alert.last_seen.desc())
    ).scalars():
        if len(alerts[a.summary.get("sha256", "")]) < MAX_ALERTS_PER_HASH:
            if (a.summary.get("trigger") or "") == "amsi":
                continue  # AMSI hashes name script buffers, not files
            alerts[a.summary["sha256"]].append(a)
    entries = {
        e.sha256: e
        for e in db.execute(
            select(HashListEntry).where(
                HashListEntry.tenant_id == tenant_id, HashListEntry.sha256.in_(shas), HashListEntry.state == "active"
            )
        ).scalars()
    }
    sizes = dict(
        db.execute(
            select(FileTransfer.sha256, FileTransfer.size_bytes).where(
                FileTransfer.tenant_id == tenant_id, FileTransfer.sha256.in_(shas), FileTransfer.state == "stored"
            )
        ).all()
    )
    lake_by_sha: dict[str, list[tuple]] = defaultdict(list)
    for r in lake:
        lake_by_sha[r[0]].append(r)
    hostnames = db.execute(select(Device.hostname).where(Device.tenant_id == tenant_id)).scalars().all()
    base_forbidden = minimize.forbidden_values(hostnames)

    records: list[dict[str, Any]] = []
    refused: dict[str, int] = defaultdict(int)
    for sha in shas:
        al = alerts.get(sha, [])
        lk = lake_by_sha.get(sha, [])
        if not al and not lk and sha not in entries:
            continue
        threat = next((a for a in al if a.summary.get("threat_name")), None)
        anomaly = any(a.summary.get("kind") == "process_anomaly" for a in al)
        s = threat.summary if threat else {}
        threat_type = _short(s.get("threat_type"), r"[a-z0-9_-]{1,32}", 32)
        if threat is not None:
            verdict = "pua" if threat_type == "pua" else "malicious"
        elif anomaly:
            verdict = "suspicious"
        elif sha in entries:
            verdict = "malicious" if entries[sha].list == "block" else "clean"
        else:
            verdict = "unknown"
        ml = None
        for a in al:
            ml = clean_ml(a.summary.get("ml"))
            if ml:
                break
        if ml is None:
            for r in sorted(lk, key=lambda r: to_utc(r[2]), reverse=True):
                try:
                    ml = clean_ml(json.loads(r[3]))
                except ValueError:
                    ml = None
                if ml:
                    break
        path = str(s.get("path") or s.get("target_path") or (al[0].summary.get("path") if al else "") or "")
        score = s.get("reputation_score")
        devices = {str(a.device_id) for a in al} | {str(r[1]) for r in lk}
        seen = [to_utc(t) for t in [a.first_seen for a in al] + [r[2] for r in lk] if t is not None]
        last = [to_utc(t) for t in [a.last_seen for a in al] + [r[2] for r in lk] if t is not None]
        rec: dict[str, Any] = {
            "sha256": sha,
            "file_type": _file_type(ml, path),
            "size": sizes.get(sha),
            "verdict": verdict,
            "threat_name": (str(s.get("threat_name"))[:200] or None) if s.get("threat_name") else None,
            "threat_type": threat_type,
            "threat_source": _short(s.get("threat_source"), r"[a-z0-9_-]{1,32}", 32),
            "rule_id": (str(s.get("rule_id"))[:200] or None) if s.get("rule_id") else None,
            "score": int(score)
            if isinstance(score, str) and re.fullmatch(r"-?\d{1,3}", score) and -1 <= int(score) <= 100
            else None,
            "ml": ml,
            "prevalence": len(devices),
            "analyst_action": _analyst_action(entries.get(sha), al),
            "path_pattern": minimize.generalize_path(path),
            "first_seen": _day(min(seen)) if seen else None,
            "last_seen": _day(max(last)) if last else None,
        }
        forbidden = base_forbidden | minimize.forbidden_values(
            str(a.summary.get(k) or "") for a in al for k in PERSONAL_SUMMARY_KEYS
        )
        why = minimize.check_record(rec, forbidden)
        if why:
            refused[why] += 1
            continue
        records.append(rec)
    return records, dict(refused)


# ------------------------------------------------------------------ observations of one hash (C3 and C6)

# Feeds of the indicator index (``ioc``, datalake migrations 0003/0015) that say a device HAD the file: an
# antimalware event, a detection, or an execution (``process_events`` carries the exec's sha256 since 0015).
OBSERVATION_FEEDS = ("av_events", "detections", "process_events")


def alert_observations(db: Session, tenant_id: uuid.UUID, sha256: str) -> list[tuple[uuid.UUID, datetime, str]]:
    """(device, first seen, threat source) of every live file alert of the tenant naming ``sha256``."""
    sha_col = Alert.summary["sha256"].astext
    rows = db.execute(
        select(Alert.device_id, Alert.first_seen, Alert.summary["threat_source"].astext).where(
            Alert.tenant_id == tenant_id, Alert.source.in_(("detection", "av")), sha_col == sha256
        )
    ).all()
    return [(dev, to_utc(first), str(src or "")) for dev, first, src in rows if first is not None]


def lake_observations(tenant_id: uuid.UUID, sha256: str, limit: int) -> dict[str, datetime]:
    """Device id -> first time the data lake saw ``sha256`` on it (AV event, detection or execution), within the
    lake's retention. Raises ``ApiError`` (503) when the data lake is down."""
    from openedr import clickhouse
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where += [
        "kind = 'sha256'",
        f"value = {q.bind(sha256, 'String')}",
        f"feed IN {q.bind(list(OBSERVATION_FEEDS), 'Array(String)')}",
    ]
    sql = (
        f"SELECT device_id, min(observed_at) AS first FROM {clickhouse_db()}.ioc "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} GROUP BY device_id ORDER BY first LIMIT {int(limit)}"
    )
    out: dict[str, datetime] = {}
    for dev, first in clickhouse.tenant_query(str(tenant_id), sql, q.params).result_rows:
        out[str(dev)] = to_utc(first.replace(tzinfo=UTC) if first.tzinfo is None else first)
    return out


def observations(
    db: Session, tenant_id: uuid.UUID, sha256: str, limit: int, *, lake: bool = True
) -> tuple[dict[str, datetime], set[str]]:
    """Every device of the tenant that saw ``sha256`` -> its first observation (alerts and, with ``lake``, the data
    lake), and the local detection sources of the hash. ``lake`` raises ``ApiError`` when the data lake is down."""
    first: dict[str, datetime] = {}
    sources: set[str] = set()
    for dev, seen, src in alert_observations(db, tenant_id, sha256):
        key = str(dev)
        first[key] = min(first.get(key, seen), seen)
        if src:
            sources.add(src.strip().lower())
    if lake:
        for key, seen in lake_observations(tenant_id, sha256, limit).items():
            first[key] = min(first.get(key, seen), seen)
    return first, sources


def sample_hints(db: Session, tenant_id: uuid.UUID, sha256: str, now: datetime) -> dict[str, Any] | None:
    """C3: the fleet's signals on a sample (``minimize.sample_hints``: sources, days since the first observation,
    prevalence band; no id, name or path). The data lake down leaves the alerts alone (the hints are best effort)."""
    from openedr.http import ApiError

    try:
        first, sources = observations(db, tenant_id, sha256, 10_000)
    except ApiError:
        first, sources = observations(db, tenant_id, sha256, 10_000, lake=False)
    return minimize.sample_hints(sources, min(first.values()) if first else None, len(first), now)
