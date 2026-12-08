# ruff: noqa: S603, S607, S108 - a test harness: docker with fixed argument lists; /tmp paths inside the agent container
"""Run every Live Discover system query on the REAL agent and record the outcome per query.

Needs a running e2e stack where ``e2e/scenario.py`` (main phase) enrolled the agent: it reuses the
scenario's tenant admin (``scenario-state.json``) and the agent's state volume and config, starts
the unmodified ``sensor-agentd`` again, and sends each query of
``backend/openedr/data/live_discover_library.json`` through ``POST /api/live-discover/runs`` (the
same path an analyst uses: signed LiveQuery action, poll, agent engine, ``action_result`` feed).

The outcome of each query (ok / empty / unavailable / truncated / invalid / too_large / timeout /
failed...) goes to ``backend/openedr/data/live_discover_validation.json`` together with the
SHA-256 of the SQL that ran; ``scripts/live_discover/build_library.py`` merges it into the
library (a query whose SQL changed since goes back to ``not_run``).

usage (from backend/, like run.sh):  uv run --frozen python ../e2e/live_discover_validate.py \
    --work e2e/.work --project openedr-e2e --console https://127.0.0.1:19443 \
    --agent-image openedr/sensor-agentd-e2e:7cdeafb2a1ec [--only id,id] [--only-not-passed]
or simply:  e2e/run.sh live-discover
"""

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scenario  # the e2e harness (Console, run_agent)

ROOT = Path(__file__).resolve().parent.parent
LIBRARY = ROOT / "backend" / "openedr" / "data" / "live_discover_library.json"
OUT = ROOT / "backend" / "openedr" / "data" / "live_discover_validation.json"
PASSED = {"ok", "empty", "unavailable"}  # "unavailable": needs the sensor / root / a log source here
RETRY = {"rejected", "expired"}  # the agent was busy (too_many_in_flight) or did not poll in time


class Session:
    """The scenario's tenant admin; logs in again when the 15-minute access token expires."""

    def __init__(self, args: argparse.Namespace, state: dict[str, Any]) -> None:
        self.state = state
        self.console = scenario.Console(args.console, args.work / "pki" / "ca.crt", state.get("admin_mfa_secret"))
        self.console.login(state["admin_username"], state["admin_password"])

    def call(self, method: str, path: str, body: dict[str, Any] | None = None, **kw: Any):  # type: ignore[no-untyped-def]
        for _ in range(2):
            r = self.console.post(path, body) if method == "POST" else self.console.get(path, **kw)
            if r.status_code != 401:
                return r
            self.console.login(self.state["admin_username"], self.state["admin_password"])
        return r


def sample_values(q: dict[str, Any]) -> dict[str, str]:
    """The e2e sample of each variable when the library has one (chosen to hit data the scenario
    produced), else its default."""
    return {v["name"]: q.get("samples", {}).get(v["name"]) or v.get("default") or "" for v in q["variables"]}


# Benign stand-ins for what the detection queries look for, planted in the agent's container as
# the agent's own unprivileged user: a copy of sleep named like a kernel thread running from a
# hidden directory in /tmp, a process whose binary was deleted, and one with LD_PRELOAD and
# HISTFILE=/dev/null in its environment. Without them most detection queries can only come back
# empty, which proves the SQL runs but not that it matches.
PLANT = (
    ("sh", "-c", "mkdir -p /tmp/.cache-x && cp /bin/sleep /tmp/.cache-x/kworker && cp /bin/sleep /tmp/upd"),
    ("-d", "-w", "/tmp/.cache-x", "/tmp/.cache-x/kworker", "3600"),
    ("-d", "-e", "LD_PRELOAD=/tmp/.cache-x/libx.so", "-e", "HISTFILE=/dev/null", "/bin/sleep", "3601"),
    ("-d", "sh", "-c", "/tmp/upd 3602 & sleep 1; rm -f /tmp/upd; wait"),
)
PLANTED = "planted: /tmp/.cache-x/kworker (sleep), a deleted /tmp/upd, LD_PRELOAD + HISTFILE=/dev/null"


def plant() -> None:
    for argv in PLANT:
        opts = [a for a in argv if a in ("-d",)]
        rest = [a for a in argv if a not in ("-d",)]
        split = 0
        while split < len(rest) and rest[split] in ("-w", "-e"):
            split += 2
        cmd = ["docker", "exec", *opts, "-u", "10001", *rest[:split], scenario.AGENT_NAME, *rest[split:]]
        subprocess.run(cmd, check=True, capture_output=True)
    time.sleep(2)


def start_agent(args: argparse.Namespace, session: Session, device_id: str) -> dict[str, Any]:
    scenario.use_project(args.project)
    if subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", scenario.AGENT_NAME],
                      capture_output=True, text=True).stdout.strip() != "true":  # fmt: skip
        before = session.call("GET", f"/api/devices/{device_id}").json().get("last_seen_at") or ""
        scenario.run_agent(args, args.work / "agent-config")

        def seen() -> dict[str, Any] | None:
            d = session.call("GET", f"/api/devices/{device_id}").json()
            return d if d.get("online") and (d.get("last_seen_at") or "") > before else None

        if not scenario.wait_for(seen, 120, 3):
            raise SystemExit("the agent did not come back online")
    return session.call("GET", f"/api/devices/{device_id}").json()


def run_one(session: Session, q: dict[str, Any], device_id: str) -> str | dict[str, Any]:
    """The run id, or the outcome when the platform refuses the query before any device sees it."""
    body = {
        "query_ref": q["id"],
        "sql": q["sql"],
        "variables": {k: v for k, v in sample_values(q).items() if v},
        "target": {"device_ids": [device_id]},
        "reason": "validação da biblioteca Live Discover no agente real",
        "ttl_seconds": 600,
    }
    for _ in range(30):
        r = session.call("POST", "/api/live-discover/runs", body)
        if r.status_code != 429:
            break
        time.sleep(3)
    if r.status_code != 201:
        error = r.json().get("error", {}) if r.headers.get("content-type", "").startswith("application/json") else {}
        return {"status": "refused", "rows": None, "bytes": None, "message": f"{r.status_code} {error or r.text[:200]}"}
    return r.json()["run"]["id"]


def outcome(session: Session, run_id: str) -> dict[str, Any] | None:
    view = session.call("GET", f"/api/live-discover/runs/{run_id}", params={"limit": 1}).json()
    if not view.get("complete"):
        return None
    device = view["devices"][0]
    action = session.call("GET", f"/api/actions/{device['action_id']}").json()
    return {
        "status": device["outcome"],
        "rows": device["rows"],
        "bytes": action.get("result", {}).get("result_data_bytes"),
        "message": device["message"],
    }


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent-image", required=True)
    p.add_argument("--only", default="", help="comma-separated query ids")
    p.add_argument("--only-not-passed", action="store_true", help="skip queries whose recorded outcome passed")
    p.add_argument("--parallel", type=int, default=4, help="runs in flight (the agent runs 4 actions at once)")
    p.add_argument("--timeout", type=int, default=300, help="seconds per query")
    p.add_argument("--no-plant", action="store_true", help="do not plant the benign detection fixtures")
    args = p.parse_args()
    state = json.loads((args.work / "scenario-state.json").read_text())
    session = Session(args, state)
    device = start_agent(args, session, state["device_id"])
    if not args.no_plant:
        plant()
    library = json.loads(LIBRARY.read_text())
    recorded = json.loads(OUT.read_text()) if OUT.exists() else {"queries": {}}
    wanted = [q for q in library["queries"] if not args.only or q["id"] in args.only.split(",")]
    if args.only_not_passed:
        wanted = [
            q
            for q in wanted
            if recorded["queries"].get(q["id"], {}).get("status") not in PASSED
            or recorded["queries"][q["id"]].get("sql_sha256") != hashlib.sha256(q["sql"].encode()).hexdigest()
        ]
    environment = (
        f"e2e: sensor-agentd {library['agent_commit']} ({device.get('arch')}, {device.get('os_name')}) in a container, "
        "user sensor-spl, --cap-drop ALL, no systemd, no eBPF sensor connected"
        + ("" if args.no_plant else f"; {PLANTED}")
    )
    print(f"validating {len(wanted)} queries on {device.get('hostname')} ({environment})", flush=True)
    queue = list(wanted)
    in_flight: dict[str, tuple[dict[str, Any], float, int]] = {}
    results: dict[str, dict[str, Any]] = {}

    def record(q: dict[str, Any], got: dict[str, Any], run_id: str | None) -> None:
        results[q["id"]] = {
            **got,
            "sql_sha256": hashlib.sha256(q["sql"].encode()).hexdigest(),
            "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "environment": environment,
            "run_id": run_id,
        }
        mark = "PASS" if got["status"] in PASSED else "FAIL"
        line = f"[{mark}] {got['status']:<11} rows={got['rows']!s:<5} {q['id']}  {got['message'] or ''}"
        print(line[:220], flush=True)
        recorded["queries"][q["id"]] = results[q["id"]]  # saved as it goes: an interrupted run keeps its work
        recorded.update(
            {
                "format": "openedr-live-discover-validation/1",
                "agent_commit": library["agent_commit"],
                "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "environment": environment,
            }
        )
        OUT.write_text(json.dumps(recorded, indent=1, ensure_ascii=False, sort_keys=True) + "\n")

    while queue or in_flight:
        while queue and len(in_flight) < args.parallel:
            q = queue.pop(0)
            attempts = results.get(q["id"], {}).get("attempts", 0)
            started = run_one(session, q, state["device_id"])
            if isinstance(started, dict):
                record(q, started, None)
            else:
                in_flight[started] = (q, time.monotonic(), attempts)
        time.sleep(2)
        for run_id, (q, started_at, attempts) in list(in_flight.items()):
            got = outcome(session, run_id)
            if got is None and time.monotonic() - started_at < args.timeout:
                continue
            del in_flight[run_id]
            got = got or {"status": "timeout", "rows": None, "bytes": None, "message": "no outcome in time"}
            if got["status"] in RETRY and attempts < 2:
                results[q["id"]] = {"attempts": attempts + 1}
                queue.append(q)
                continue
            record(q, got, run_id)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "live_discover" / "build_library.py")], check=True)
    counts: dict[str, int] = {}
    for r in results.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("outcomes:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    failed = [i for i, r in results.items() if r["status"] not in PASSED]
    print(
        f"{len(results) - len(failed)}/{len(results)} passed" + (f"; not passed: {', '.join(failed)}" if failed else "")
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
