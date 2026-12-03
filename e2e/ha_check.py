# ruff: noqa: S603, S607, S608 - a test harness that drives docker with fixed argument lists; SQL
# literals are UUIDs/integers generated here, never outside input.
"""High-availability check: real failures injected into a running stack with deploy/ha/compose.ha.yml.

Synthetic devices speak the agent contract through nginx, as e2e/smoke.py does: enrollment with a
token, then a loop of status reports and feed batches with unique batch ids. Each batch is sealed
once and re-sent with the SAME body until acknowledged, on 408/425/429/5xx and on network errors,
like sensor-agentd (contract §2 and §6.4; the agent's own timeouts: connect 10 s, I/O 30 s). A
console client keeps reading and logging in. Per phase, while that load runs:

  gateway        docker kill one gateway replica, then replace it (docker compose up)
  api            docker kill one api replica, then replace it
  postgres       stop the primary cleanly, promote the replica (deploy/ha/pg-failover.sh)
  postgres-kill  the same with SIGKILL (a crash): measures what asynchronous replication loses
  postgres-partition  the primary goes silent (docker network disconnect: no FIN, no RST, like a
                 lost host), is fenced (killed, removed), the replica is promoted
  failback       deploy/ha/pg-rebuild.sh failback: old primary rebuilt as a standby, switched back,
                 the replica re-cloned; the load keeps running through it

Each phase checks that every batch was acknowledged, that ClickHouse `events FINAL` holds exactly
the acknowledged rows (none lost, none duplicated), that PostgreSQL has one ledger row per batch,
that console reads kept working, plus the phase's own checks. It reports retries and the longest
gap. Evidence: <work>/e2e-result-ha.json. Secrets are never printed.

usage: cd backend && uv run python ../e2e/ha_check.py --work DIR --console URL --agent URL \\
           [--phases gateway,api,postgres,failback,postgres-kill,failback,postgres-partition,failback]
           [--devices 6]
The docker compose context (COMPOSE_PROJECT_NAME, COMPOSE_FILE with deploy/ha/compose.ha.yml,
COMPOSE_ENV_FILES) comes from the environment, as exported by deploy/ha/failover-test.sh.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import threading
import time
import uuid
import zlib
from collections import Counter
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scenario import check, finish_results, new_password

ROOT = Path(__file__).resolve().parent.parent
HA_DIR = ROOT / "deploy" / "ha"
FEED = "ha_probe"  # a scheduled-pack feed name: stored in `events` only, no typed view
ITEMS_PER_BATCH = 10
BATCH_EVERY_S = 0.5
STATUS_EVERY_S = 5.0
CONSOLE_EVERY_S = 0.5
CONSOLE_LOGIN_EVERY_S = 30.0
DRAIN_S = 180.0  # after the load stops, how long a device keeps re-sending its last batch
TIMEOUT = httpx.Timeout(30.0, connect=10.0)  # sensor-agentd: connect 10 s, I/O 30 s
STATUS = (
    '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
    '<meta timestamp="t" softwareVersion="3.0.0"/><deviceId>{d}</deviceId><tenantId>{t}</tenantId>'
    '<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
    'rollbacks="0" chunkKinds="feature_flags,data_collection"/></cs:computerStatus>'
)


def transient(status: int) -> bool:
    return status in (408, 425, 429) or status >= 500


def log(msg: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


# ----------------------------------------------------------------------------- docker / stores


def dc(*args: str, timeout: float = 900, check_rc: bool = True) -> subprocess.CompletedProcess:
    out = subprocess.run(["docker", "compose", *args], text=True, capture_output=True, timeout=timeout)
    if check_rc and out.returncode != 0:
        raise RuntimeError(f"docker compose {' '.join(args[:3])} failed: {out.stderr.strip()[-800:]}")
    return out


def running(service: str) -> bool:
    return bool(dc("ps", "-q", "--status", "running", service).stdout.strip())


def pg(service: str, sql: str) -> str:
    """psql as the owner over the container's Unix socket (trust inside the container only)."""
    out = dc(
        "exec",
        "-T",
        service,
        "psql",
        "-U",
        "openedr",
        "-d",
        "openedr",
        "-X",
        "-qAt",
        "-F",
        "|",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
        timeout=60,
    )
    return out.stdout.strip()


def pg_primary() -> str | None:
    for service in ("postgres", "postgres-replica"):
        if running(service):
            try:
                if pg(service, "select pg_is_in_recovery()") == "f":
                    return service
            except RuntimeError:
                continue
    return None


def ch(sql: str) -> str:
    # The owner password is expanded inside the container from its own environment; never printed.
    script = 'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" -q "$0"'
    return dc("exec", "-T", "clickhouse", "sh", "-c", script, sql, timeout=120).stdout.strip()


def containers(service: str) -> list[dict[str, str]]:
    ids = dc("ps", "-a", "-q", service).stdout.split()
    if not ids:
        return []
    fmt = (
        "{{.Name}}|{{.Id}}|{{.State.Status}}|{{.State.StartedAt}}|"
        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
    )
    rows = subprocess.run(["docker", "inspect", "-f", fmt, *ids], text=True, capture_output=True, check=True).stdout
    out = []
    for line in rows.splitlines():
        name, cid, status, started, ips = line.split("|")
        out.append(
            {
                "name": name.lstrip("/"),
                "id": cid[:12],
                "status": status,
                "started": started,
                "ips": " ".join(sorted(ips.split())),
            }
        )
    return sorted(out, key=lambda c: c["name"])


def requests_served(container_id: str, since_wall: float, route_part: str) -> int:
    """Count the app's own JSON request log lines for a route since a wall-clock time."""
    out = subprocess.run(
        ["docker", "logs", "--since", f"{since_wall:.0f}", container_id], text=True, capture_output=True
    )
    n = 0
    for line in (out.stdout + out.stderr).splitlines():
        if route_part not in line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("msg") == "request" and route_part in str(rec.get("route", "")):
            n += 1
    return n


def replication_evidence() -> dict[str, Any]:
    primary = pg_primary()
    ev: dict[str, Any] = {"primary": primary}
    if primary is None:
        return ev
    rows = pg(
        primary,
        "select application_name, client_addr, state, sync_state, sent_lsn, write_lsn, flush_lsn, "
        "replay_lsn, pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint, "
        "coalesce(round((extract(epoch from replay_lag) * 1000)::numeric, 1), 0) "
        "from pg_stat_replication order by application_name",
    )
    keys = [
        "application_name",
        "client_addr",
        "state",
        "sync_state",
        "sent_lsn",
        "write_lsn",
        "flush_lsn",
        "replay_lsn",
        "replay_lag_bytes",
        "replay_lag_ms",
    ]
    ev["pg_stat_replication"] = [dict(zip(keys, r.split("|"), strict=False)) for r in rows.splitlines() if r]
    ev["slots"] = pg(
        primary,
        "select slot_name || ':' || active || ':' || coalesce(wal_status, '-') from pg_replication_slots order by 1",
    ).splitlines()
    standby = "postgres-replica" if primary == "postgres" else "postgres"
    if running(standby):
        try:
            r = pg(
                standby,
                "select pg_is_in_recovery(), coalesce((select status from pg_stat_wal_receiver), '-'), "
                "pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn(), "
                "coalesce(round(extract(epoch from now() - pg_last_xact_replay_timestamp())::numeric, 2), -1)",
            )
            k = ["in_recovery", "wal_receiver", "receive_lsn", "replay_lsn", "last_replayed_xact_age_s"]
            ev["standby"] = {"service": standby, **dict(zip(k, r.split("|"), strict=False))}
        except RuntimeError as exc:
            ev["standby"] = {"service": standby, "error": str(exc)[-200:]}
    return ev


def streaming_ok(ev: dict[str, Any], max_lag_bytes: int = 16 * 1024 * 1024) -> bool:
    rows = [r for r in ev.get("pg_stat_replication", []) if r.get("application_name") == "openedr_replica"]
    return bool(rows) and rows[0]["state"] == "streaming" and int(rows[0]["replay_lag_bytes"] or 0) <= max_lag_bytes


def run_script(name: str, *args: str, timeout: float = 900) -> tuple[int, str, float]:
    started = time.monotonic()
    out = subprocess.run([str(HA_DIR / name), *args], text=True, capture_output=True, timeout=timeout)
    text = (out.stdout + out.stderr).strip()
    for line in text.splitlines():
        print(f"    | {line}", flush=True)
    return out.returncode, text, time.monotonic() - started


def audit_anchor() -> str:
    """The current audit anchor, as the operator would publish it (`openedr audit-anchor`); older
    backends without that command anchor on the newest row (`<id>:<hash>`)."""
    out = dc(
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "migrate",
        "python",
        "-m",
        "openedr.cli",
        "audit-anchor",
        check_rc=False,
        timeout=300,
    )
    line = out.stdout.strip().splitlines()[-1:] if out.returncode == 0 else []
    if line and ":" in line[0]:
        return line[0]
    primary = pg_primary() or "postgres"
    return pg(primary, "select id || ':' || hash from audit_event order by id desc limit 1")


def verify_audit(anchor: str | None) -> tuple[int, str]:
    cmd = ["run", "--rm", "--no-deps", "-T", "migrate", "python", "-m", "openedr.cli", "verify-audit"]
    if anchor:
        cmd += ["--anchor", anchor]
    out = dc(*cmd, check_rc=False, timeout=300)
    line = next((x for x in out.stdout.splitlines() if x.startswith("audit chain")), out.stderr.strip()[-300:])
    return out.returncode, line


def signer_on_primary(since_wall: float, timeout: float = 90) -> tuple[bool, dict[str, Any]]:
    """The signer holds a session (its LISTEN connection) on the current primary; when it reconnected."""
    deadline = time.monotonic() + timeout
    ev: dict[str, Any] = {}
    while time.monotonic() < deadline:
        primary = pg_primary()
        n = (
            int(pg(primary, "select count(*) from pg_stat_activity where usename = 'openedr_signer'") or 0)
            if primary
            else 0
        )
        ev = {"primary": primary, "signer_sessions": n}
        if n > 0:
            out = dc("logs", "--no-log-prefix", "--since", f"{int(since_wall)}", "signer", check_rc=False).stdout
            for line in out.splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("msg") in ("lost the database connection", "connected"):
                    ev.setdefault("log", []).append(f"{rec.get('ts')} {rec.get('msg')}")
            return True, ev
        time.sleep(2)
    return False, ev


# ----------------------------------------------------------------------------- load


@dataclass
class DeviceState:
    device_id: str
    tenant_id: str
    bearer: str
    next_batch: int = 1


@dataclass
class Ack:
    device: str
    batch: int
    items: int
    sent: float
    acked: float
    attempts: int
    duplicate: bool


@dataclass
class PhaseLoad:
    """Synthetic devices + one console client for the duration of one phase."""

    agent_url: str
    console_url: str
    ca: Path
    devices: list[DeviceState]
    reader_user: str  # a viewer: no second factor required, so it can log in every 30 s
    reader_password: str
    tag: str
    stop: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    acks: list[Ack] = field(default_factory=list)
    gave_up: list[dict[str, Any]] = field(default_factory=list)
    retries: Counter = field(default_factory=Counter)
    failure_times: list[float] = field(default_factory=list)
    longest_request_s: float = 0.0
    console_longest_request_s: float = 0.0
    status_ok: int = 0
    console_ok_times: list[float] = field(default_factory=list)
    console_retries: Counter = field(default_factory=Counter)
    console_failure_times: list[float] = field(default_factory=list)
    console_gave_up: int = 0
    console_logins: int = 0
    console_unexpected: Counter = field(default_factory=Counter)
    stopped_at: float = 0.0
    started_at: float = 0.0
    threads: list[threading.Thread] = field(default_factory=list)

    # -- plumbing
    def _deadline_passed(self, hard_deadline: float | None) -> bool:
        now = time.monotonic()
        if hard_deadline is not None and now > hard_deadline:
            return True
        return self.stop.is_set() and now > self.stopped_at + DRAIN_S

    def send(
        self, client: httpx.Client, method: str, path: str, who: str, hard_deadline: float | None = None, **kw: Any
    ) -> tuple[httpx.Response | None, int]:
        """One logical request, retried like the agent: transient statuses and network errors."""
        delay, attempts = 0.25, 0
        while True:
            attempts += 1
            t0 = time.monotonic()
            resp: httpx.Response | None = None
            try:
                resp = client.request(method, path, **kw)
                reason = f"http_{resp.status_code}"
            except httpx.TransportError as exc:
                reason = type(exc).__name__
            took = time.monotonic() - t0
            with self.lock:
                if who == "console":
                    self.console_longest_request_s = max(self.console_longest_request_s, took)
                else:
                    self.longest_request_s = max(self.longest_request_s, took)
            if resp is not None and not transient(resp.status_code):
                return resp, attempts
            with self.lock:
                if who == "console":
                    self.console_retries[reason] += 1
                    self.console_failure_times.append(time.monotonic())
                else:
                    self.retries[f"{who}:{reason}"] += 1
                    self.failure_times.append(time.monotonic())
            if self._deadline_passed(hard_deadline):
                return None, attempts
            wait = delay
            retry_after = resp.headers.get("retry-after", "") if resp is not None else ""
            if retry_after.isdigit():  # honoured, capped so the test measures the platform, not politeness
                wait = max(wait, min(int(retry_after), 2))
            time.sleep(wait * random.uniform(0.8, 1.2))  # noqa: S311 - jitter, not crypto
            delay = min(delay * 2, 2.0)

    def _refresh(self, client: httpx.Client, dev: DeviceState) -> None:
        r, _ = self.send(
            client,
            "POST",
            f"/devices/{dev.device_id}/session",
            "session",
            hard_deadline=time.monotonic() + 120,
            headers={"Authorization": f"Bearer {dev.bearer}"},
            json={},
        )
        if r is not None and r.status_code == 200:
            dev.bearer = r.json()["session_bearer"]

    # -- device
    def device_loop(self, dev: DeviceState) -> None:
        client = httpx.Client(
            base_url=self.agent_url,
            verify=str(self.ca),
            timeout=TIMEOUT,
            limits=httpx.Limits(max_keepalive_connections=2, keepalive_expiry=30),
        )
        next_status = 0.0
        try:
            while not self.stop.is_set():
                if time.monotonic() >= next_status:
                    self.post_status(client, dev)
                    next_status = time.monotonic() + STATUS_EVERY_S
                self.post_batch(client, dev)
                self.stop.wait(BATCH_EVERY_S)
        finally:
            client.close()

    def post_status(self, client: httpx.Client, dev: DeviceState) -> None:
        body = STATUS.format(d=dev.device_id, t=dev.tenant_id)
        for _ in range(2):
            r, _ = self.send(
                client,
                "POST",
                f"/devices/{dev.device_id}/status",
                "status",
                hard_deadline=time.monotonic() + 60,
                headers={"Authorization": f"Bearer {dev.bearer}"},
                content=body,
            )
            if r is not None and r.status_code == 401:
                self._refresh(client, dev)
                continue
            if r is not None and r.status_code == 200:
                with self.lock:
                    self.status_ok += 1
            return

    def post_batch(self, client: httpx.Client, dev: DeviceState) -> None:
        batch = dev.next_batch
        now = int(time.time())
        items = [
            {
                "query": FEED,
                "timestamp": now,
                "columns": {"seq": f"{batch}:{i}", "phase": self.tag, "device": dev.device_id},
            }
            for i in range(ITEMS_PER_BATCH)
        ]
        raw = json.dumps({"batchId": batch, "items": items}).encode()
        body = zlib.compress(raw)  # sealed once: every retry sends the same bytes
        sent = time.monotonic()
        total_attempts = 0
        for _ in range(3):
            headers = {
                "Authorization": f"Bearer {dev.bearer}",
                "Content-Type": "application/json",
                "Content-Encoding": "deflate",
                "X-Device-Id": dev.device_id,
                "X-Tenant-Id": dev.tenant_id,
                "X-Batch-Id": str(batch),
                "X-Uncompressed-Length": str(len(raw)),
            }
            r, attempts = self.send(
                client, "POST", f"/devices/{dev.device_id}/feeds/scheduled_query", "feed", headers=headers, content=body
            )
            total_attempts += attempts
            if r is not None and r.status_code == 401:
                with self.lock:
                    self.retries["feed:http_401_refresh"] += 1
                self._refresh(client, dev)
                continue
            break
        if r is not None and r.status_code == 202:
            ack = Ack(
                dev.device_id,
                batch,
                ITEMS_PER_BATCH,
                sent,
                time.monotonic(),
                total_attempts,
                bool(r.json().get("duplicate")),
            )
            with self.lock:
                self.acks.append(ack)
        else:
            with self.lock:
                self.gave_up.append(
                    {"device": dev.device_id, "batch": batch, "status": r.status_code if r is not None else None}
                )
        dev.next_batch += 1  # a refused batch is dead-lettered by the agent; here it is a failure

    # -- console
    def _login(self, http: httpx.Client) -> str | None:
        r, _ = self.send(
            http,
            "POST",
            "/api/auth/login",
            "console",
            hard_deadline=time.monotonic() + 120,
            json={"username": self.reader_user, "password": self.reader_password},
        )
        if r is None or r.status_code != 200:
            with self.lock:
                self.console_gave_up += 1
                self.console_unexpected[f"login_{r.status_code if r is not None else 'none'}"] += 1
            return None
        with self.lock:
            self.console_logins += 1
        return r.json()["access_token"]

    def console_loop(self) -> None:
        http = httpx.Client(base_url=self.console_url, verify=str(self.ca), timeout=TIMEOUT)
        token = self._login(http)
        next_login = time.monotonic() + CONSOLE_LOGIN_EVERY_S
        try:
            while not self.stop.is_set():
                for path in ("/api/devices", "/api/alerts"):
                    r, _ = self.send(
                        http,
                        "GET",
                        path,
                        "console",
                        hard_deadline=time.monotonic() + 120,
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    if r is None:
                        with self.lock:
                            self.console_gave_up += 1
                    elif r.status_code == 200:
                        with self.lock:
                            self.console_ok_times.append(time.monotonic())
                    else:
                        with self.lock:
                            self.console_unexpected[f"{path}:{r.status_code}"] += 1
                        if r.status_code == 401:
                            token = self._login(http)
                if time.monotonic() >= next_login:
                    token = self._login(http) or token
                    next_login = time.monotonic() + CONSOLE_LOGIN_EVERY_S
                self.stop.wait(CONSOLE_EVERY_S)
        finally:
            http.close()

    # -- lifecycle
    def start(self) -> None:
        self.started_at = time.monotonic()
        self.threads = [threading.Thread(target=self.device_loop, args=(d,), daemon=True) for d in self.devices]
        self.threads.append(threading.Thread(target=self.console_loop, daemon=True))
        for t in self.threads:
            t.start()

    def finish(self) -> bool:
        self.stopped_at = time.monotonic()
        self.stop.set()
        for t in self.threads:
            t.join(timeout=DRAIN_S + 60)
        return not any(t.is_alive() for t in self.threads)

    # -- report
    def summary(self, fault_at: float | None) -> dict[str, Any]:
        with self.lock:
            acks = list(self.acks)
            by_dev: dict[str, list[float]] = {}
            for a in acks:
                by_dev.setdefault(a.device, []).append(a.acked)
            gap, gap_dev = 0.0, None
            for dev, times in by_dev.items():
                times = [self.started_at, *sorted(times)]
                g = max(b - a for a, b in pairwise(times)) if len(times) > 1 else 0.0
                if g > gap:
                    gap, gap_dev = g, dev
            cons = [self.started_at, *sorted(self.console_ok_times)]
            console_gap = max((b - a for a, b in pairwise(cons)), default=0.0)
            rel = (lambda t: round(t - fault_at, 2)) if fault_at else (lambda t: round(t - self.started_at, 2))
            return {
                "devices": len(self.devices),
                "batches_acked": len(acks),
                "items_acked": sum(a.items for a in acks),
                "batches_given_up": self.gave_up,
                "acked_as_duplicate": sum(a.duplicate for a in acks),
                "retries": dict(self.retries),
                "retries_total": sum(self.retries.values()),
                "max_attempts_for_one_batch": max((a.attempts for a in acks), default=0),
                "longest_gap_between_acks_s": round(gap, 2),
                "longest_gap_device": gap_dev,
                "longest_single_request_s": round(self.longest_request_s, 2),
                "failures_window_s": [rel(self.failure_times[0]), rel(self.failure_times[-1])]
                if self.failure_times
                else None,
                "status_reports_ok": self.status_ok,
                "console": {
                    "reads_ok": len(self.console_ok_times),
                    "logins_ok": self.console_logins,
                    "retries": dict(self.console_retries),
                    "gave_up": self.console_gave_up,
                    "unexpected": dict(self.console_unexpected),
                    "longest_gap_between_reads_s": round(console_gap, 2),
                    "longest_single_request_s": round(self.console_longest_request_s, 2),
                    "failures_window_s": [rel(self.console_failure_times[0]), rel(self.console_failure_times[-1])]
                    if self.console_failure_times
                    else None,
                },
            }

    def acked_pairs(self, before: float | None = None) -> list[tuple[str, int]]:
        with self.lock:
            return [(a.device, a.batch) for a in self.acks if before is None or a.acked <= before]


# ----------------------------------------------------------------------------- verification


def ledger_count(pairs: list[tuple[str, int]]) -> int:
    if not pairs:
        return 0
    primary = pg_primary()
    if primary is None:
        raise RuntimeError("no PostgreSQL primary")
    total = 0
    for i in range(0, len(pairs), 400):
        chunk = pairs[i : i + 400]
        values = ",".join(f"('{uuid.UUID(d)}'::uuid,{int(b)}::bigint)" for d, b in chunk)
        total += int(
            pg(
                primary,
                f"select count(*) from feed_batch f join (values {values}) v(d, b) "
                "on f.device_id = v.d and f.batch_id = v.b",
            )
        )
    return total


def verify_phase(name: str, load: PhaseLoad, tenant_id: str, summary: dict[str, Any]) -> None:
    acked = summary["batches_acked"]
    check(
        f"{name}: every feed batch acknowledged (clients retried 5xx/network errors like the agent)",
        not summary["batches_given_up"] and acked > 0,
        {
            k: summary[k]
            for k in (
                "batches_acked",
                "items_acked",
                "batches_given_up",
                "acked_as_duplicate",
                "retries",
                "retries_total",
                "max_attempts_for_one_batch",
                "longest_gap_between_acks_s",
                "longest_single_request_s",
                "failures_window_s",
                "status_reports_ok",
            )
        },
    )
    where = f"tenant_id = '{uuid.UUID(tenant_id)}' AND feed = '{FEED}' AND columns['phase'] = '{load.tag}'"
    final = ch(
        f"SELECT count(), uniqExact(device_id, columns['seq']), uniqExact(device_id, batch_id) "
        f"FROM openedr.events FINAL WHERE {where} FORMAT TSV"
    ).split("\t")
    raw = ch(f"SELECT count() FROM openedr.events WHERE {where} FORMAT TSV")
    rows, unique_items, batches = (int(x) for x in final)
    check(
        f"{name}: ClickHouse events FINAL holds exactly the acknowledged rows (none lost, none duplicated)",
        rows == summary["items_acked"] and unique_items == rows and batches == acked,
        {
            "expected_rows": summary["items_acked"],
            "events_final_rows": rows,
            "unique_items": unique_items,
            "batches": batches,
            "expected_batches": acked,
            "rows_before_merge": int(raw),
            "note": "rows_before_merge > rows: re-sent batches collapsed by the deterministic event_id",
        },
    )
    pairs = load.acked_pairs()
    ledger = ledger_count(pairs)
    check(
        f"{name}: PostgreSQL ledger has one row per acknowledged batch (on the current primary)",
        ledger == len(pairs),
        {"acked_batches": len(pairs), "ledger_rows": ledger, "primary": pg_primary()},
    )
    c = summary["console"]
    check(
        f"{name}: console reads and logins kept working (with retries)",
        c["gave_up"] == 0 and not c["unexpected"] and c["reads_ok"] > 0 and c["logins_ok"] > 0,
        c,
    )


# ----------------------------------------------------------------------------- phases


@dataclass
class Ctx:
    args: argparse.Namespace
    ca: Path
    state: dict[str, Any]
    devices: list[DeviceState]
    runs: Counter = field(default_factory=Counter)
    _admin: Any = None

    def load(self, phase: str) -> PhaseLoad:
        self.runs[phase] += 1
        tag = f"{phase}-{self.runs[phase]}-{uuid.uuid4().hex[:6]}"
        return PhaseLoad(
            self.args.agent,
            self.args.console,
            self.ca,
            self.devices,
            self.state["reader_username"],
            self.state["reader_password"],
            tag,
        )

    def admin_call(self, method: str, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
        """The tenant admin (password + TOTP), retried across a failover; one client, so a TOTP step
        is never replayed."""

        if self._admin is None:
            self._admin = admin_console(self.args.console, self.ca, self.state["admin_mfa_secret"])
        last: Exception | None = None
        for _ in range(30):
            try:
                if not self._admin.token:
                    self._admin.login(self.state["admin_username"], self.state["admin_password"])
                r = self._admin.get(path) if method == "GET" else self._admin.post(path, body)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                last, self._admin.token = exc, ""
                limited = isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429
                time.sleep(7 if limited else 2)
                continue
            if r.status_code == 401:
                self._admin.token = ""
                continue
            if transient(r.status_code):
                time.sleep(2)
                continue
            return r
        raise RuntimeError(f"admin {method} {path} kept failing: {last}")


def kill_replica(ctx: Ctx, service: str, route_part: str) -> None:
    name = service
    before = containers(service)
    check(
        f"{name}: {len(before)} replicas running behind nginx before the fault",
        len([c for c in before if c["status"] == "running"]) >= 2,
        before,
    )
    load = ctx.load(name)
    load.start()
    time.sleep(ctx.args.warmup)
    victim = before[0]
    fault_wall, fault_at = time.time(), time.monotonic()
    subprocess.run(["docker", "kill", victim["id"]], check=True, capture_output=True)
    log(f"{name}: docker kill {victim['name']} ({victim['ips']})")
    time.sleep(ctx.args.down_for)
    after_kill = containers(service)
    # docker kill counts as a manual stop: the restart policy does not bring it back. Replace it.
    replaced_wall = time.time()
    dc("up", "-d", "--no-deps", "--no-build", "--wait", service, timeout=300)
    replaced_at = time.monotonic()
    log(f"{name}: replaced after {replaced_at - fault_at:.1f}s (docker compose up -d --no-deps {service})")
    time.sleep(ctx.args.observe)
    load.finish()
    summary = load.summary(fault_at)
    after = containers(service)
    served = {c["name"]: requests_served(c["id"], replaced_wall + 2, route_part) for c in after}
    check(
        f"{name}: nginx routes to every replica after the killed one is replaced",
        len(after) >= 2 and all(c["status"] == "running" for c in after) and all(v > 0 for v in served.values()),
        {
            "killed": victim,
            "state_after_kill": after_kill,
            "after_replacement": after,
            f"requests_served_since_replacement ({route_part})": served,
            "replaced_after_s": round(replaced_at - fault_at, 1),
            "fault_wall": fault_wall,
        },
    )
    verify_phase(name, load, ctx.state["tenant_id"], summary)


def postgres_failover(ctx: Ctx, mode: str) -> bool:
    name = {"stop": "postgres", "kill": "postgres-kill", "partition": "postgres-partition"}[mode]
    ev = replication_evidence()
    if ev.get("primary") != "postgres":
        check(f"{name}: topology before the fault (postgres primary, postgres-replica standby)", False, ev)
        return False
    load = ctx.load(name)
    load.start()
    time.sleep(ctx.args.warmup)
    ev = replication_evidence()
    check(f"{name}: replica streaming and in sync before the fault (pg_stat_replication, lag)", streaming_ok(ev), ev)
    marker = f"ha-before-{load.tag}"
    created = ctx.admin_call("POST", "/api/enrollment-tokens", {"name": marker, "max_uses": 1, "expires_in_days": 1})
    anchor = audit_anchor()
    counts_before = pg(
        "postgres",
        "select (select count(*) from device) || '|' || (select count(*) from feed_batch)"
        " || '|' || (select count(*) from audit_event)",
    )
    time.sleep(1.0)  # let the marker's commit reach the standby in the clean-stop case
    fault_wall, fault_at = time.time(), time.monotonic()
    acked_before = load.acked_pairs(before=fault_at)
    fault: dict[str, Any] = {"mode": mode}
    if mode == "stop":
        dc("stop", "-t", "30", "postgres")
    elif mode == "kill":  # the process dies: the kernel still closes its sockets (peers see a reset)
        dc("kill", "-s", "SIGKILL", "postgres")
    else:  # host or network loss: the primary goes silent, nobody receives a FIN or RST
        victim = containers("postgres")[0]
        fmt = "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}"
        nets = subprocess.run(
            ["docker", "inspect", "-f", fmt, victim["id"]], text=True, capture_output=True, check=True
        )
        backend = next(n for n in nets.stdout.split() if n.endswith("_backend"))
        subprocess.run(
            ["docker", "network", "disconnect", "-f", backend, victim["id"]], check=True, capture_output=True
        )
        time.sleep(ctx.args.partition_for)
        # The operator fences the unreachable node for good (the lost host never comes back as is).
        subprocess.run(["docker", "kill", victim["id"]], capture_output=True)
        subprocess.run(["docker", "rm", "-f", victim["id"]], check=True, capture_output=True)
        fault.update(disconnected_from=backend, silent_for_s=ctx.args.partition_for, then="killed and removed")
    log(f"{name}: primary {fault}")
    time.sleep(ctx.args.detect_delay)
    rc, out, took = run_script("pg-failover.sh")
    promoted_at = time.monotonic()
    check(
        f"{name}: deploy/ha/pg-failover.sh promoted postgres-replica (pg_promote) and fenced the old primary",
        rc == 0 and pg_primary() == "postgres-replica",
        {"exit": rc, "took_s": round(took, 1), "output_tail": out.splitlines()[-6:]},
    )

    def resumed() -> float | None:
        with load.lock:
            return min((a.acked for a in load.acks if a.acked > promoted_at), default=None)

    def console_resumed() -> float | None:
        with load.lock:
            return min((t for t in load.console_ok_times if t > promoted_at), default=None)

    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and (resumed() is None or console_resumed() is None):
        time.sleep(0.5)
    gw, api = resumed(), console_resumed()
    check(
        f"{name}: gateway and api resume against the promoted replica (multi-host URL, no .env change)",
        gw is not None and api is not None,
        {
            "first_feed_ack_after_fault_s": round(gw - fault_at, 2) if gw else None,
            "first_console_read_after_fault_s": round(api - fault_at, 2) if api else None,
            "first_feed_ack_after_promotion_s": round(gw - promoted_at, 2) if gw else None,
        },
    )
    ok, sig = signer_on_primary(fault_wall)
    check(f"{name}: signer reconnected to the new primary (session in pg_stat_activity)", ok, sig)
    time.sleep(ctx.args.observe)
    load.finish()
    summary = load.summary(fault_at)
    # Data written before the fault is on the new primary.
    names = {t["name"] for t in ctx.admin_call("GET", "/api/enrollment-tokens").json().get("items", [])}
    after_token = ctx.admin_call(
        "POST", "/api/enrollment-tokens", {"name": f"ha-after-{load.tag}", "max_uses": 1, "expires_in_days": 1}
    )
    lost = len(acked_before) - ledger_count(acked_before)
    counts_after = pg(
        "postgres-replica",
        "select (select count(*) from device) || '|' || "
        "(select count(*) from feed_batch) || '|' || (select count(*) from audit_event)",
    )
    rc_a, audit_line = verify_audit(anchor)
    check(
        f"{name}: data written before the fault is on the new primary (marker, anchor, acknowledged batches)",
        created.status_code == 201 and marker in names and lost == 0 and rc_a == 0,
        {
            "marker_token_present": marker in names,
            "acked_batches_before_fault": len(acked_before),
            "their_ledger_rows_missing_on_new_primary": lost,
            "counts_before(device|feed_batch|audit)": counts_before,
            "counts_after": counts_after,
            "anchor_taken_before_fault": anchor,
        },
    )
    check(
        f"{name}: openedr verify-audit passes on the new primary (with the pre-fault anchor)",
        rc_a == 0,
        {"exit": rc_a, "output": audit_line},
    )
    check(
        f"{name}: the new primary accepts writes", after_token.status_code == 201, {"status": after_token.status_code}
    )
    rpo = {
        "mode": mode,
        "fault": fault,
        "ledger_rows_lost": lost,
        "promotion_s": round(took, 1),
        "rto_feed_s": round(gw - fault_at, 2) if gw else None,
        "rto_console_s": round(api - fault_at, 2) if api else None,
    }
    ctx.state.setdefault("measured", {})[name] = rpo
    verify_phase(name, load, ctx.state["tenant_id"], summary)
    return pg_primary() == "postgres-replica"


def failback(ctx: Ctx) -> bool:
    name = "failback"
    load = ctx.load(name)
    load.start()
    time.sleep(ctx.args.warmup)
    started_wall, started = time.time(), time.monotonic()
    rc, out, took = run_script("pg-rebuild.sh", "failback")
    ev = replication_evidence()
    check(
        f"{name}: deploy/ha/pg-rebuild.sh failback restored postgres as primary and re-cloned postgres-replica",
        rc == 0
        and ev.get("primary") == "postgres"
        and streaming_ok(ev)
        and ev.get("standby", {}).get("in_recovery") == "t",
        {"exit": rc, "took_s": round(took, 1), "replication": ev, "output_tail": out.splitlines()[-8:]},
    )
    ok, sig = signer_on_primary(started_wall)
    check(f"{name}: signer reconnected after the switchover (session in pg_stat_activity)", ok, sig)
    time.sleep(ctx.args.observe)
    load.finish()
    summary = load.summary(started)
    rc_a, audit_line = verify_audit(None)
    check(f"{name}: openedr verify-audit passes after the fail-back", rc_a == 0, {"output": audit_line})
    ctx.state.setdefault("measured", {})[f"failback-{ctx.runs[name]}"] = {
        "took_s": round(took, 1),
        "feed_gap_s": summary["longest_gap_between_acks_s"],
        "console_gap_s": summary["console"]["longest_gap_between_reads_s"],
    }
    verify_phase(name, load, ctx.state["tenant_id"], summary)
    return rc == 0


# ----------------------------------------------------------------------------- setup


def admin_console(url: str, ca: Path, mfa_secret: str) -> Any:
    """A console client for an account with TOTP. The server accepts each 30-s step once, and another
    client may just have used the current one: start from the next step."""
    from scenario import Console

    from openedr import mfa

    console = Console(url, ca, mfa_secret=mfa_secret)
    console._last_step = mfa.current_step()
    return console


def login(console: Any, username: str, password: str, new_password: str | None = None) -> None:
    """Console.login, waiting out nginx's login budget (10/min per address, burst 5, shared by
    /api/auth/login and /api/auth/mfa/verify): a rejected code was never seen by the API."""
    for attempt in range(12):
        try:
            console.login(username, password, new_password=new_password)
            return
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 429 or attempt == 11:
                raise
            time.sleep(7)


def setup(args: argparse.Namespace, ca: Path) -> tuple[dict[str, Any], list[DeviceState]]:
    """Tenant, its admin (password + TOTP, enrolled here), a viewer for the console loop and N enrolled
    devices; kept in <work>/ha-state.json (0600) so the check can run again on the same stack."""
    from scenario import Console

    path = args.work / "ha-state.json"
    state: dict[str, Any] = json.loads(path.read_text()) if path.exists() else {}
    if not state:
        root = Console(args.console, ca)
        state["root_password"] = new_password()
        login(
            root,
            "root@platform",
            (args.work / "bootstrap.password").read_text().strip(),
            new_password=state["root_password"],
        )
        state["root_mfa_secret"] = root.mfa_secret
        slug = "ha" + uuid.uuid4().hex[:6]
        created = root.post("/api/tenants", {"slug": slug, "name": "HA check", "admin_username": "admin"})
        if created.status_code == 201:  # multi-tenant stack: a tenant of its own
            body = created.json()
            admin = Console(args.console, ca)
            state["admin_password"] = new_password()
            login(admin, body["admin"]["username"], body["temporary_password"], new_password=state["admin_password"])
            state.update(admin_username=body["admin"]["username"], admin_mfa_secret=admin.mfa_secret)
        else:  # one stack per company (OPENEDR_MULTI_TENANT=false): the bootstrap tenant and its admin
            admin = root
            state.update(
                admin_username="root@platform", admin_password=state["root_password"], admin_mfa_secret=root.mfa_secret
            )
        state.update(devices=[])
        reader = admin.post("/api/users", {"username": "reader", "role": "viewer"})
        reader.raise_for_status()
        state["reader_password"] = new_password()
        state["reader_username"] = reader.json()["user"]["username"]
        login(
            Console(args.console, ca),
            state["reader_username"],
            reader.json()["temporary_password"],
            new_password=state["reader_password"],
        )
        path.write_text(json.dumps(state))
        os.chmod(path, 0o600)
    else:
        admin = None
    missing = args.devices - len(state["devices"])
    if missing > 0:
        if admin is None:  # a re-run: log in again (the first run's client is gone)
            admin = admin_console(args.console, ca, state["admin_mfa_secret"])
            login(admin, state["admin_username"], state["admin_password"])
        token = admin.post("/api/enrollment-tokens", {"name": "ha-check", "max_uses": missing, "expires_in_days": 1})
        token.raise_for_status()
        agent = httpx.Client(base_url=args.agent, verify=str(ca), timeout=TIMEOUT)
        for i in range(missing):
            for _ in range(10):
                r = agent.post(
                    "/enroll",
                    json={
                        "registration_token": token.json()["token"],
                        "hostname": f"ha-host-{len(state['devices']) + 1:02d}",
                        "agent_version": "3.0.0",
                        "arch": "x86_64",
                    },
                )
                if r.status_code != 429:
                    break
                time.sleep(7)
            r.raise_for_status()
            dev = r.json()
            state["tenant_id"] = dev["tenant_id"]
            state["devices"].append(
                {
                    "device_id": dev["device_id"],
                    "tenant_id": dev["tenant_id"],
                    "bearer": dev["session_bearer"],
                    "next_batch": 1,
                }
            )
            log(f"setup: device {i + 1}/{missing} enrolled")
        path.write_text(json.dumps(state))
        os.chmod(path, 0o600)
    return state, [DeviceState(**d) for d in state["devices"][: args.devices]]


def save_state(args: argparse.Namespace, state: dict[str, Any], devices: list[DeviceState]) -> None:
    by_id = {d.device_id: d for d in devices}
    for d in state["devices"]:
        if d["device_id"] in by_id:
            d["bearer"], d["next_batch"] = by_id[d["device_id"]].bearer, by_id[d["device_id"]].next_batch
    path = args.work / "ha-state.json"
    path.write_text(json.dumps(state))
    os.chmod(path, 0o600)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument(
        "--phases", default="gateway,api,postgres,failback,postgres-kill,failback,postgres-partition,failback"
    )
    p.add_argument("--devices", type=int, default=6)
    p.add_argument("--warmup", type=float, default=8.0, help="seconds of load before the fault")
    p.add_argument("--observe", type=float, default=15.0, help="seconds of load after each step")
    p.add_argument(
        "--down-for", type=float, default=45.0, help="seconds a killed replica stays down (> 30 s agent timeout)"
    )
    p.add_argument(
        "--partition-for", type=float, default=5.0, help="seconds the primary stays silent before it is fenced"
    )
    p.add_argument("--detect-delay", type=float, default=0.0, help="seconds between the fault and the promotion")
    args = p.parse_args()
    if "compose.ha.yml" not in os.environ.get("COMPOSE_FILE", ""):
        print(
            "COMPOSE_FILE must include deploy/ha/compose.ha.yml (run through deploy/ha/failover-test.sh)",
            file=sys.stderr,
        )
        return 2
    ca = args.work / "pki" / "ca.crt"
    state, devices = setup(args, ca)
    ctx = Ctx(args, ca, state, devices)
    ev = replication_evidence()
    check("baseline: postgres primary, postgres-replica streaming (pg_stat_replication)", streaming_ok(ev), ev)
    try:
        for phase in [x.strip() for x in args.phases.split(",") if x.strip()]:
            log(f"=== phase {phase}")
            if phase == "gateway":
                kill_replica(ctx, "gateway", "/feeds/")
            elif phase == "api":
                kill_replica(ctx, "api", "/api/devices")
            elif phase in ("postgres", "postgres-kill", "postgres-partition"):
                mode = {"postgres": "stop", "postgres-kill": "kill", "postgres-partition": "partition"}[phase]
                if not postgres_failover(ctx, mode):
                    log("topology not as expected after the failover: stopping here")
                    break
            elif phase == "failback":
                if not failback(ctx):
                    log("fail-back failed: stopping here")
                    break
            else:
                print(f"unknown phase {phase}", file=sys.stderr)
                return 2
            save_state(args, state, devices)
    finally:
        save_state(args, state, devices)
    print(json.dumps({"measured": state.get("measured", {})}, indent=2))
    return finish_results(args.work, "ha")


if __name__ == "__main__":
    sys.exit(main())
