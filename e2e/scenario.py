# ruff: noqa: S603, S607 - a test harness that drives docker with fixed argument lists
"""End-to-end scenario: the REAL SEGARK sensor-agentd against a running SEGARK EDR stack.

Driven only through public interfaces: the management API (console port), the agent port (through
the agent itself), `docker compose exec` for evidence that has no API yet (data lake row counts),
and the agent's own status file. Every check records its evidence in ``<work>/e2e-result.json``.
Secrets (passwords, tokens) are never printed.

usage: python e2e/scenario.py --work DIR --project NAME --console URL --agent-image IMAGE
"""

import argparse
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
# The agent's own configuration templates (agentd.example.json, updater.example.json). CI points
# E2E_AGENT_TEMPLATES at systemd/ of the pinned agent checkout, so the config is the one that agent ships;
# without it, the platform's copy (tests/fixtures/agent, an older agent's templates).
AGENT_TEMPLATES = Path(os.environ.get("E2E_AGENT_TEMPLATES") or ROOT / "backend" / "tests" / "fixtures" / "agent")
# Container/volume names, prefixed with the Compose project in main() so stacks can coexist.
AGENT_NAME = "openedr-e2e-agentd"
AGENT_STATE = "openedr-e2e-agentd-state"
AGENT_RUN = "openedr-e2e-agentd-run"  # /run/sensor-spl: the agentd sensor socket, shared with the emulator
EMULATOR = "openedr-e2e-sensor-emu"
CONTROL = "openedr-e2e-sensor-ctl"  # the sensor's control channel stand-in (e2e/sensor-emulator/control.py)
CONTROL_SOCKET = "/run/sensor-spl/sensor-control.sock"


def use_project(project: str) -> None:
    global AGENT_NAME, AGENT_STATE, AGENT_RUN, EMULATOR, CONTROL
    AGENT_NAME, AGENT_STATE = f"{project}-agentd", f"{project}-agentd-state"
    AGENT_RUN, EMULATOR = f"{project}-agentd-run", f"{project}-sensor-emu"
    CONTROL = f"{project}-sensor-ctl"


# Test-only deviations from the agent's own agentd.example.json: the container has no systemd, no
# eBPF sensor and no isolation helper; the sensor's control socket is served by a stand-in in the
# shared run directory, and the test needs short intervals.
CONTAINER_OVERLAY: dict[str, Any] = {
    "intervals": {
        "command_poll_secs": 5,
        "command_poll_min_secs": 3,
        "command_poll_max_secs": 10,
        "status_secs": 10,
        "telemetry_flush_secs": 5,
        "session_check_secs": 10,
        "status_file_secs": 2,
        "shutdown_grace_secs": 5,
    },
    "enroll": {"max_attempts": 3, "total_deadline_secs": 60},
    "telemetry": {
        "start_splay_ms": 0,
        "packs": [{"name": "os_version", "sql": "SELECT name, version FROM os_version", "interval_secs": 30}],
    },
    "policy": {
        "check_interval_secs": 30,
        "min_interval_secs": 10,
        "flag_defaults_file": None,
        "control_socket": CONTROL_SOCKET,
    },
    # The sensor emulator runs as the agent's own UID (the real sensor runs as root, uid 0).
    "sensor": {"allowed_uids": [10001]},
    # No sensor service to watch here: the stand-in speaks only while the scenario feeds it, so the
    # agent's sensor watchdog (agent contract §14, on by default) would raise SENSOR-DOWN detections of
    # its own (never connected within 300 s, then silent) on top of the scenario's one.
    "self_protection": {"enabled": False},
}
CONTAINER_DELETE = [("sensor", "ipc_group"), ("isolation",)]
BASE_SERVER_KINDS = {
    "allowlists",
    "antimalware",
    "data_collection",
    "feature_flags",
    "isolation_exceptions",
    "network_block",
}

results: list[dict[str, Any]] = []


def new_password() -> str:
    return "Pw9-" + secrets.token_hex(16)


def check(name: str, ok: bool, evidence: Any) -> bool:
    results.append({"check": name, "result": "PASS" if ok else "FAIL", "evidence": evidence})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)
    return ok


def wait_for(predicate, timeout: float, interval: float = 2.0):  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = value
    return base


class Console:
    def __init__(self, url: str, ca: Path, mfa_secret: str | None = None) -> None:
        self.http = httpx.Client(base_url=url, verify=str(ca), timeout=30)
        self.token = ""
        self.mfa_secret = mfa_secret  # base32; set when this client enrols the account
        self._last_step = -1

    def _totp(self) -> str:
        """The current TOTP code; waits for the next 30-s step if this client already used this one
        (the server never accepts the same step twice)."""
        import base64

        from openedr import mfa

        while mfa.current_step() <= self._last_step:
            time.sleep(1)
        self._last_step = mfa.current_step()
        secret = base64.b32decode(self.mfa_secret + "=" * (-len(self.mfa_secret) % 8))
        return mfa.totp(secret, self._last_step)

    def login(self, username: str, password: str, new_password: str | None = None) -> None:
        # nginx allows 10 logins/min per address (burst 5): back off on 429 like a real client.
        # 502/503 right after a restart (nginx re-resolving, R2-02) are retried as well.
        for _ in range(12):
            r = self.http.post("/api/auth/login", json={"username": username, "password": password})
            if r.status_code not in (429, 502, 503):
                break
            time.sleep(7 if r.status_code == 429 else 2)
        r.raise_for_status()
        data = r.json()
        if data.get("mfa_required"):  # second factor
            if not self.mfa_secret:
                raise RuntimeError(f"{username} has MFA but this client does not know the secret")
            r = self.http.post("/api/auth/mfa/verify", json={"mfa_token": data["mfa_token"], "code": self._totp()})
            if r.status_code == 401:
                # Another client (the console spec, a previous phase) may have used this 30-s step
                # for the same account: the server never accepts a step twice. Try the next one.
                r = self.http.post("/api/auth/mfa/verify", json={"mfa_token": data["mfa_token"], "code": self._totp()})
            r.raise_for_status()
            data = r.json()
        self.token = data["access_token"]
        if data.get("must_change_password") and new_password:
            body = {"current_password": password, "new_password": new_password}
            self.post("/api/auth/change-password", body).raise_for_status()
            self.login(username, new_password)
            return
        if data.get("user", {}).get("mfa_enrollment_required"):
            self.enrol_mfa()

    def enrol_mfa(self) -> None:
        """Enrol a TOTP authenticator for the logged-in account (required for admins by default)."""
        setup = self.post("/api/auth/mfa/setup")
        setup.raise_for_status()
        self.mfa_secret = setup.json()["secret"]
        self.post("/api/auth/mfa/activate", {"code": self._totp()}).raise_for_status()

    def _h(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def get(self, path: str, **kw: Any) -> httpx.Response:
        return self.http.get(path, headers=self._h(), **kw)

    def post(self, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
        return self.http.post(path, json=body or {}, headers=self._h())

    def patch_json(self, path: str, body: dict[str, Any]) -> httpx.Response:
        return self.http.patch(path, json=body, headers=self._h())

    def put(self, path: str, body: dict[str, Any]) -> httpx.Response:
        return self.http.put(path, json=body, headers=self._h())


def compose(args: argparse.Namespace, *cmd: str, capture: bool = True) -> str:
    full = [
        "docker",
        "compose",
        "-p",
        args.project,
        "--env-file",
        str(args.work / ".env"),
        "-f",
        str(ROOT / "deploy" / "docker-compose.yml"),
        "-f",
        str(ROOT / "e2e" / "compose.e2e.yml"),
        *cmd,
    ]
    out = subprocess.run(full, check=True, text=True, capture_output=capture)
    return out.stdout if capture else ""


def datalake(args: argparse.Namespace, sql: str) -> str:
    # The owner password is expanded inside the container from its own environment; never printed.
    script = 'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" -q "$0"'
    return compose(args, "exec", "-T", "clickhouse", "sh", "-c", script, sql).strip()


def agent_config(args: argparse.Namespace, bundle: bytes, token: str) -> Path:
    site = args.work / "site"
    shutil.rmtree(site, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(bundle)) as tar:
        tar.extractall(site, filter="data")
    bundle_dir = site / "openedr-site"
    rendered = args.work / "rendered"
    subprocess.run(
        [sys.executable, "-I", str(bundle_dir / "apply-site.py"), str(AGENT_TEMPLATES), str(bundle_dir), str(rendered)],
        check=True,
        capture_output=True,
    )
    cfg = json.loads((rendered / "agentd.json").read_text())
    merge(cfg, CONTAINER_OVERLAY)
    if "response" in cfg:
        # Newer templates hand response actions to the root `sensor-responder` (agent contract §13). This
        # container runs agentd alone, so they run in agentd itself, as they do when the template has no
        # such section (older agents; README "Not covered yet: the root responder").
        cfg["response"]["mode"] = "in_process"
    for path in CONTAINER_DELETE:
        node = cfg
        for key in path[:-1]:
            node = node.get(key, {})
        node.pop(path[-1], None)
    out = args.work / "agent-config"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    (out / "agentd.json").write_text(json.dumps(cfg, indent=2))
    for name in ("ca.pem", "agentd-action-keys.json", "policy-keys.json", "terminal-jwt.pub"):
        if name == "terminal-jwt.pub" and not (bundle_dir / "etc" / name).exists():
            continue  # Live Response not configured on this platform: the agentd gets no terminal section
        shutil.copy(bundle_dir / "etc" / name, out / name)
    (out / "enroll.token").write_text(token + "\n")
    # The agent container runs as its own UID (sensor-spl, 10001), not as whoever runs this script (the
    # self-hosted runner is 1001, under umask 077): it must be able to READ the mount, or the entrypoint
    # reports "/config/agentd.json ausente". The entrypoint copies every file to /etc/sensor-spl with the
    # owner and modes the agentd insists on (token 0600), so the modes here only gate reading. The parent
    # work directory stays 0700 (run.sh), so other users on the host still cannot reach these files.
    os.chmod(out, 0o755)
    for f in out.iterdir():
        os.chmod(f, 0o644)
    return out


def run_agent(args: argparse.Namespace, cfg: Path, *command: str, detach: bool = True) -> subprocess.CompletedProcess:
    base = [
        "docker",
        "run",
        "--name",
        AGENT_NAME,
        "--hostname",
        "e2e-host-01",
        "--network",
        f"{args.project}_edge",
        "--init",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--label",
        "openedr.e2e=agentd",
        "-v",
        f"{cfg}:/config:ro",
        "-v",
        f"{AGENT_STATE}:/var/lib/sensor-spl",
        "-v",
        f"{AGENT_RUN}:/run/sensor-spl",
    ]
    subprocess.run(["docker", "rm", "-f", AGENT_NAME], capture_output=True)
    if detach:
        return subprocess.run([*base[:2], "-d", *base[2:], args.agent_image, *command], check=True, capture_output=True)
    return subprocess.run([*base, "--rm", args.agent_image, *command], capture_output=True, text=True)


def run_emulator(args: argparse.Namespace) -> subprocess.CompletedProcess:
    """The sensor stand-in (e2e/sensor-emulator) in its own container, same UID as agentd, no network."""
    image = f"openedr/backend:{os.environ.get('OPENEDR_VERSION', 'e2e')}"  # any image with python3
    subprocess.run(["docker", "rm", "-f", EMULATOR], capture_output=True)
    return subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--name",
            EMULATOR,
            "--network",
            "none",
            "--user",
            "10001:10001",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "-v",
            f"{AGENT_RUN}:/run/sensor-spl",
            "-v",
            f"{ROOT / 'e2e' / 'sensor-emulator'}:/emu:ro",
            "--entrypoint",
            "python",
            image,
            "-I",
            "/emu/emulator.py",
            "--socket",
            "/run/sensor-spl/agentd-sensor.sock",
            "--scenario",
            "attack",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


def live_response(args: argparse.Namespace, admin: Console, device_id: str, ca: Path) -> None:
    """Live Response against the REAL agent: the console opens a session, the agentd runs the signed
    LiveTerminal action, its reverse_terminal (crate 05) dials the relay through nginx's agent port,
    and the operator's WebSocket (console port) types a command and reads the shell's output."""
    import ssl

    from websockets.sync.client import connect

    status = admin.get("/api/live-response/status").json()
    created = admin.post(
        f"/api/devices/{device_id}/terminal-sessions", {"purpose": "e2e: live response against the real agent"}
    )
    if not check(
        "Live Response: session requested (responder+, MFA, purpose) and LiveTerminal action queued",
        created.status_code == 201,
        {"status": status, "create": created.status_code, "error": created.json().get("error")},
    ):
        return
    body = created.json()
    sid = body["session"]["id"]
    url = args.console.replace("https://", "wss://") + body["ws_url"]
    ctx = ssl.create_default_context(cafile=str(ca))
    states: list[str] = []
    output = b""
    closed = None
    started = time.monotonic()
    connected_after = None
    try:
        with connect(url, ssl=ctx, open_timeout=15, max_size=1 << 20) as ws:
            ws.send(json.dumps({"type": "auth", "ticket": body["ticket"]}))
            deadline = time.monotonic() + 120  # agent poll + signer + relay client start
            while time.monotonic() < deadline and "connected" not in states:
                msg = json.loads(ws.recv(timeout=max(1.0, deadline - time.monotonic())))
                if msg.get("type") == "status":
                    states.append(msg["state"])
                elif msg.get("type") in ("error", "closed"):
                    closed = msg
                    break
            if "connected" in states:
                connected_after = round(time.monotonic() - started, 1)
                ws.send(b"\x02" + (40).to_bytes(2, "big") + (132).to_bytes(2, "big"))
                ws.send(b"\x00id; echo openedr-lr-ok\n")
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and b"\nopenedr-lr-ok" not in output.replace(b"\r", b""):
                    frame = ws.recv(timeout=max(1.0, deadline - time.monotonic()))
                    if isinstance(frame, bytes) and frame[:1] == b"\x01":
                        output += frame[1:]
                ws.send(json.dumps({"type": "end"}))
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and closed is None:
                    frame = ws.recv(timeout=max(1.0, deadline - time.monotonic()))
                    if isinstance(frame, str) and json.loads(frame).get("type") == "closed":
                        closed = json.loads(frame)
    except Exception as exc:  # noqa: BLE001 - recorded as evidence of the failed check
        closed = closed or {"exception": f"{type(exc).__name__}: {exc}"[:300]}
    # bash wraps each command's output in bracketed-paste and prompt escape sequences: compare text only
    text = re.sub(
        r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]", "", output.decode(errors="replace")
    )
    lines = [line.strip() for line in text.replace("\r", "").split("\n")]
    check(
        "Live Response: the real agent's reverse terminal connects; `id; echo openedr-lr-ok` runs in its shell",
        states[:1] == ["waiting_agent"]
        and "connected" in states
        and "openedr-lr-ok" in lines
        and any(line.startswith("uid=") for line in lines)
        and (closed or {}).get("reason") == "ended_by_operator",
        {
            "states": states,
            "connected_after_s": connected_after,
            "uid_line": next((line for line in lines if line.startswith("uid=")), None),
            "marker_line": "openedr-lr-ok" in lines,
            "output_bytes": len(output),
            "output": [line for line in lines if line][:8],
            "closed": closed,
        },
    )

    def ended() -> dict[str, Any] | None:
        v = admin.get(f"/api/terminal-sessions/{sid}").json()
        return v if v["state"] in ("closed", "failed", "expired") else None

    session = wait_for(ended, 20, 1) or admin.get(f"/api/terminal-sessions/{sid}").json()
    transcript = admin.get(f"/api/terminal-sessions/{sid}/transcript")
    jsonl = admin.get(f"/api/terminal-sessions/{sid}/transcript", params={"format": "jsonl"})
    records = [json.loads(line) for line in jsonl.text.splitlines() if line.strip()]
    typed = "".join(r["text"] for r in records if r["direction"] == "in")
    lt = admin.get(f"/api/actions/{session['action_id']}").json()

    def cancels() -> list[dict[str, Any]]:
        items = admin.get("/api/actions", params={"device_id": device_id, "limit": 20}).json()["items"]
        return [a for a in items if a["kind"] == "Cancel" and a["payload"].get("actionId") == session["action_id"]]

    # The Cancel reaches the agent at its next poll; agentd answers it (the shell may already be gone).
    final = ("succeeded", "failed", "rejected", "expired", "cancelled")
    cancel = wait_for(lambda: (c := cancels()) and c[0]["state"] in final and c, 60, 2) or cancels()
    audit_actions = {}
    for action in (
        "terminal.session.create",
        "terminal.operator.connect",
        "terminal.agent.connect",
        "terminal.session.end",
        "terminal.transcript.download",
    ):
        items = admin.get("/api/audit", params={"action": action, "limit": 50}).json().get("items", [])
        audit_actions[action] = sum(1 for i in items if i.get("target_id") == sid)
    check(
        "Live Response: session closed with counters, transcript (output and keystrokes), signed action and audit",
        session["state"] == "closed"
        and session["close_reason"] == "ended_by_operator"
        and session["bytes_from_agent"] > 0
        and session["bytes_to_agent"] > 0
        and transcript.status_code == 200
        and "openedr-lr-ok" in transcript.text
        and "uid=" in transcript.text
        and "id; echo openedr-lr-ok" in typed
        and lt["state"] == "succeeded"
        and lt["payload"].get("token") == "[redacted]"
        and len(cancel) == 1
        and cancel[0]["state"] in ("succeeded", "failed")
        and all(audit_actions.values()),
        {
            "session": {k: session.get(k) for k in ("state", "close_reason", "bytes_from_agent", "bytes_to_agent")},
            "transcript_bytes": len(transcript.content),
            "jsonl_records": {d: sum(r["direction"] == d for r in records) for d in ("in", "out", "resize", "event")},
            "live_terminal_action": {"state": lt["state"], "result": lt.get("result", {}).get("result_status")},
            "cancel_action": cancel
            and {
                "state": cancel[0]["state"],
                "payload": cancel[0]["payload"],
                "agent_message": cancel[0]["result"].get("result_message"),
            },
            "audit": audit_actions,
        },
    )


def run_control(args: argparse.Namespace, cfg: Path) -> None:
    """The sensor's control channel stand-in (e2e/sensor-emulator/control.py): same UID as agentd, no
    network, verifies every signed policy with the platform's policy keyring before answering."""
    image = f"openedr/backend:{os.environ.get('OPENEDR_VERSION', 'e2e')}"  # any image with python3 + cryptography
    subprocess.run(["docker", "rm", "-f", CONTROL], capture_output=True)
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            CONTROL,
            "--network",
            "none",
            "--user",
            "10001:10001",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--label",
            "openedr.e2e=sensor-control",
            "-v",
            f"{AGENT_RUN}:/run/sensor-spl",
            "-v",
            f"{ROOT / 'e2e' / 'sensor-emulator'}:/emu:ro",
            "-v",
            f"{cfg / 'policy-keys.json'}:/keys/policy-keys.json:ro",
            "--entrypoint",
            "python",
            image,
            "-I",
            "/emu/control.py",
            "--socket",
            CONTROL_SOCKET,
            "--keys",
            "/keys/policy-keys.json",
        ],
        check=True,
        capture_output=True,
    )


def control_log() -> list[dict[str, Any]]:
    out = subprocess.run(["docker", "logs", CONTROL], capture_output=True, text=True).stdout
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def agent_status() -> dict[str, Any]:
    r = subprocess.run(
        ["docker", "exec", AGENT_NAME, "cat", "/var/lib/sensor-spl/agentd-status.json"], capture_output=True, text=True
    )
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent-image", required=True)
    p.add_argument("--phase", choices=["main", "after-dr"], default="main")
    args = p.parse_args()
    use_project(args.project)
    if args.phase == "after-dr":
        return after_dr(args)
    ca = args.work / "pki" / "ca.crt"
    root_password = (args.work / "bootstrap.password").read_text().strip()

    # --- platform admin creates the customer tenant; the tenant admins take over
    root = Console(args.console, ca)
    root.login("root@platform", root_password, new_password=new_password())
    # Only this disposable, unlicensed test installation uses observation mode.
    root.put("/api/license/enforcement", {"mode": "observe"}).raise_for_status()
    created = root.post("/api/tenants", {"slug": "acme", "name": "ACME e2e", "admin_username": "acme-admin"}).json()
    other = root.post("/api/tenants", {"slug": "globex", "name": "Globex e2e", "admin_username": "globex-admin"}).json()
    # Experimental multi-tenant mode: new tenants get their pinned data lake readers from the
    # operator's provision-roles (owner credentials), as docs/OPERATIONS.md says.
    compose(args, "run", "--rm", "--no-deps", "migrate", "python", "-m", "openedr.cli", "provision-roles")
    admin = Console(args.console, ca)
    admin_pw = new_password()
    admin.login(created["admin"]["username"], created["temporary_password"], new_password=admin_pw)
    second = admin.post("/api/users", {"username": "acme-admin2", "role": "admin"}).json()
    admin2 = Console(args.console, ca)
    admin2.login(second["user"]["username"], second["temporary_password"], new_password=new_password())
    # A peer of admin2 (both created by the tenant admin): the independent approver (R3-01).
    third = admin.post("/api/users", {"username": "acme-admin3", "role": "admin"}).json()
    admin3 = Console(args.console, ca)
    admin3.login(third["user"]["username"], third["temporary_password"], new_password=new_password())
    # Both now own their password and second factor; they become independent of the admin who created them
    # once OPENEDR_FOUR_EYES_INDEPENDENCE_S has passed (24 h in production, short in this e2e) (R4-01).
    owned_at = time.monotonic()
    outsider = Console(args.console, ca)
    outsider.login(other["admin"]["username"], other["temporary_password"], new_password=new_password())

    token = admin.post(
        "/api/enrollment-tokens",
        {"name": "e2e", "group": "lab", "tags": {"env": "e2e"}, "max_uses": 2, "expires_in_days": 1},
    ).json()
    bundle = admin.get("/api/site-bundle")
    check(
        "site bundle downloaded by the tenant admin",
        bundle.status_code == 200,
        {"status": bundle.status_code, "bytes": len(bundle.content)},
    )
    cfg = agent_config(args, bundle.content, token["token"])

    # --- the real agent: dry-run, then run
    subprocess.run(["docker", "volume", "rm", "-f", AGENT_STATE, AGENT_RUN], capture_output=True)
    dry = run_agent(args, cfg, "dry-run", detach=False)
    check(
        "agent dry-run accepts the config built from the site bundle",
        dry.returncode == 0,
        {"exit": dry.returncode, "tail": dry.stderr.strip().splitlines()[-3:]},
    )
    run_control(args, cfg)
    run_agent(args, cfg)

    def enrolled() -> dict[str, Any] | None:
        items = admin.get("/api/devices").json()["items"]
        return items[0] if items and items[0].get("last_status_at") else None

    device = wait_for(enrolled, 90)
    check(
        "agent enrolled and reported status",
        bool(device),
        device
        and {k: device.get(k) for k in ("hostname", "state", "agent_version", "group", "tags", "last_status_at")},
    )
    if not device:
        return finish(args, "main")
    device_id = device["id"]
    check(
        "other tenant cannot see the device",
        outsider.get(f"/api/devices/{device_id}").status_code == 404,
        {"status": outsider.get(f"/api/devices/{device_id}").status_code},
    )

    # --- signed policies. Every device gets its device type's base policies (servers:
    # one per type; workstations: all but FIM, migration 0042); the
    # manifest carries feature_flags, which agentd pushes to the sensor before activating the policy
    # (the control channel stand-in verifies the signed document like a sensor with --policy-keys).
    def policy_view() -> dict[str, Any]:
        return admin.get(f"/api/devices/{device_id}/policy").raise_for_status().json()

    def effective() -> dict[str, Any]:
        return admin.get(f"/api/devices/{device_id}/effective-policies").raise_for_status().json()

    def synced_after(previous: str | None) -> dict[str, Any] | None:
        view = policy_view()
        rev = (view.get("desired") or {}).get("rev")
        return view if view.get("in_sync") and rev and rev != previous else None

    def kinds_of(view: dict[str, Any]) -> list[str]:
        return sorted(c["kind"] for c in ((view.get("manifest") or view.get("desired") or {}).get("chunks") or []))

    all_bases = [p for p in admin.get("/api/policies").json()["items"] if p["is_base"]]
    bases = [p for p in all_bases if p.get("device_type", "server") == "server"]
    synced = wait_for(lambda: synced_after(None), 150, 3)
    eff = effective()
    agent_policy = agent_status().get("policy", {})
    rev = (synced or {}).get("desired", {}).get("rev")
    policy_attempts = [e for e in control_log() if e.get("event") == "policy_apply"]
    base_applied = check(
        "base policies (9 server types, 8 workstation types) signed and applied by the agent (a Linux server); "
        "the signed flags reached the sensor stand-in",
        # 9 tipos para servidor e 8 para estação (FIM só em servidor); os de controle (device_control, firewall,
        # disk_encryption) e o bloqueio de rede (network_block) têm base desligada/auditoria e só viram chunk para
        # agentes que os anunciam
        len(bases) == 9
        and len(all_bases) == 17
        and bool(synced)
        and all(t["policy"] and t["policy"]["is_base"] for t in eff["types"])
        # the kinds a Linux server's base policies must carry; newer chunk kinds (ransomguard, behavior, tls_pins…)
        # may join without breaking this check, but none of these may go missing
        and BASE_SERVER_KINDS.issubset(kinds_of(eff))
        and agent_policy.get("sensor_rev") == rev
        and any(e.get("rev") == rev and e.get("verdict") == "applied" for e in policy_attempts),
        {
            "bases": sorted(p["type"] for p in bases),
            "manifest_kinds": kinds_of(eff),
            "desired": rev,
            "agent": {k: agent_policy.get(k) for k in ("rev_applied", "sensor_rev", "verify_failures", "last_error")},
            "sensor_stand_in": policy_attempts[-3:],
        },
    )
    if not base_applied:
        # The remaining policy checks depend on the base generation having been applied.
        return finish(args, "main")

    # A data collection policy for the device's tag, with custom scheduled queries: the platform sends
    # the agent's pack (all 109 queries disabled here) plus two own queries as a signed telemetry_pack.
    catalog = admin.get("/api/policy-types/scheduled-queries").json()
    content = {
        "collection": {"tables": {"dns_events": {"window_secs": 20}}, "daily_upload_limit_mb": 500},
        "scheduled_queries": {
            "mode": "custom",
            "overrides": {q["name"]: {"enabled": False} for q in catalog["queries"]},
            "custom": [
                {
                    "name": "os_version",
                    "sql": "SELECT name, version FROM os_version",
                    "interval": 30,
                    "snapshot": False,
                    "description": "e2e: the feed the container config pack also produces",
                    "category": "inventory",
                },
                {
                    "name": "e2e_policy_pack",
                    "sql": "SELECT name, version, platform FROM os_version",
                    "interval": 15,
                    "snapshot": True,
                    "description": "e2e: proves the policy pack runs",
                    "category": "custom",
                },
            ],
        },
    }
    coll = admin.post("/api/policies", {"name": "e2e-coleta", "type": "data_collection"}).json()
    admin.post(f"/api/policies/{coll['id']}/versions", {"content": content, "note": "e2e: consultas próprias"})
    published = admin.post(f"/api/policies/{coll['id']}/versions/2/publish").json()
    targeted = admin.put(f"/api/policies/{coll['id']}/targets", {"targets": [{"type": "tag", "value": "env:e2e"}]})
    previous = rev
    synced = wait_for(lambda: synced_after(previous), 150, 3)
    eff = effective()
    dc = next(t for t in eff["types"] if t["type"] == "data_collection")
    rev = (synced or {}).get("desired", {}).get("rev")

    def pack_rows() -> int:
        sql = (
            f"SELECT count() FROM openedr.events WHERE device_id = '{uuid.UUID(device_id)}' "  # noqa: S608 - uuid.UUID() canonical id
            "AND feed = 'e2e_policy_pack'"
        )
        out = datalake(args, sql)
        return int(out) if out.isdigit() else 0

    rows = wait_for(pack_rows, 120, 5) or 0
    check(
        "tag-targeted data collection policy: telemetry_pack signed and applied; its own query reaches the data lake",
        published.get("approval_required") is False
        and targeted.status_code == 200
        and bool(synced)
        and dc["policy"]["id"] == coll["id"]
        and dc["matched_target"] == {"type": "tag", "value": "env:e2e"}
        and "telemetry_pack" in kinds_of(eff)
        and rows > 0,
        {"why": dc["why"], "manifest_kinds": kinds_of(eff), "desired": rev, "e2e_policy_pack_rows": rows},
    )

    # One administrator publishes by default; this tenant turns the optional second-administrator
    # approval on to exercise it (R4-01/R4-02 below).
    default_settings = admin.get("/api/policy-settings").json()
    turned_on = admin.put("/api/policy-settings", {"require_second_approval": True})
    check(
        "policy settings: one administrator by default; the second-administrator approval can be required",
        default_settings.get("require_second_approval") is False
        and turned_on.status_code == 200
        and turned_on.json().get("require_second_approval") is True,
        {"default": default_settings, "turned_on": turned_on.status_code},
    )

    # R4-01: two accounts the same administrator has just provisioned cannot form a four-eyes pair.
    pair = []
    for name in ("acme-pair-a", "acme-pair-b"):
        made = admin.post("/api/users", {"username": name, "role": "admin"}).json()
        console = Console(args.console, ca)
        console.login(made["user"]["username"], made["temporary_password"], new_password=new_password())
        pair.append(console)
    probe = pair[0].post("/api/policies", {"name": "e2e-r4-01", "type": "exclusions"}).json()
    probe_v2 = {"allowlists": {"onaccess_path_exclusions": ["/opt/e2e-r4-01"]}}
    pair[0].post(f"/api/policies/{probe['id']}/versions", {"content": probe_v2, "note": "e2e: R4-01"})
    pair[0].post(f"/api/policies/{probe['id']}/versions/2/publish")
    sibling = pair[1].post(f"/api/policies/{probe['id']}/versions/2/approve")
    archived = admin.post(f"/api/policies/{probe['id']}/archive")
    check(
        "four eyes (R4-01): two accounts just provisioned by the same admin cannot approve each other",
        sibling.status_code == 403 and sibling.json().get("error", {}).get("code") == "four_eyes",
        {"approve": sibling.status_code, "error": sibling.json().get("error"), "archived": archived.status_code},
    )
    window = int(_env_lines((args.work / ".env").read_text()).get("OPENEDR_FOUR_EYES_INDEPENDENCE_S", "86400"))
    time.sleep(max(0.0, owned_at + window + 1 - time.monotonic()))  # admin2/admin3 are independent now

    # Four eyes on an exclusion (R4-02): the author who publishes cannot approve; an independent admin
    # can; a rejected version is never published again.
    excl = admin2.post("/api/policies", {"name": "e2e-exclusoes", "type": "exclusions"}).json()
    v2 = {"allowlists": {"onaccess_path_exclusions": ["/opt/e2e-app"]}}
    admin2.post(f"/api/policies/{excl['id']}/versions", {"content": v2, "note": "e2e: app em /opt"})
    request = admin2.post(f"/api/policies/{excl['id']}/versions/2/publish").json()
    self_approve = admin2.post(f"/api/policies/{excl['id']}/versions/2/approve")
    approved = admin3.post(f"/api/policies/{excl['id']}/versions/2/approve")
    v3 = {"allowlists": {"onaccess_path_exclusions": ["/opt/e2e-app"], "sha256_allow": ["0" * 64]}}
    admin2.post(f"/api/policies/{excl['id']}/versions", {"content": v3, "note": "e2e: hash permitido"})
    admin2.post(f"/api/policies/{excl['id']}/versions/3/publish")
    rejected = admin3.post(f"/api/policies/{excl['id']}/versions/3/reject", {"reason": "e2e: hash desconhecido"})
    republish = admin2.post(f"/api/policies/{excl['id']}/versions/3/publish")
    retarget = admin2.put(f"/api/policies/{excl['id']}/targets", {"targets": [{"type": "device", "value": device_id}]})
    previous = rev
    synced = wait_for(lambda: synced_after(previous), 150, 3)
    rev = (synced or {}).get("desired", {}).get("rev")
    excl_eff = next(t for t in effective()["types"] if t["type"] == "exclusions")
    check(
        "four eyes (R4-02): the publisher cannot approve, an independent admin can, a rejected version stays rejected",
        request.get("approval_required") is True
        and self_approve.status_code == 403
        and approved.status_code == 200
        and rejected.status_code == 200
        and republish.status_code == 409
        and retarget.status_code == 200
        and bool(synced)
        and excl_eff["policy"]["id"] == excl["id"],
        {
            "request": request.get("state"),
            "self_approve": self_approve.status_code,
            "approve_by_peer": approved.status_code,
            "reject": rejected.status_code,
            "republish_rejected": republish.status_code,
            "applied": bool(synced),
        },
    )

    # The sensor's control channel goes away: a new policy is delivered and verified but deferred (never
    # half applied); when the sensor is back, agentd applies it.
    subprocess.run(["docker", "stop", "-t", "2", CONTROL], capture_output=True)
    current = admin.get(f"/api/policies/{coll['id']}").json()["versions"][-1]["content"]
    current["flags"]["telemetry.tables.dns_events"] = False
    admin.post(f"/api/policies/{coll['id']}/versions", {"content": current, "note": "e2e: sem DNS"})
    admin.post(f"/api/policies/{coll['id']}/versions/3/publish").raise_for_status()
    applied_before = rev
    new_rev = wait_for(
        lambda: (
            (v := policy_view()).get("desired", {}).get("status") == "signed"
            and v["desired"]["rev"] != applied_before
            and v["desired"]["rev"]
        ),
        60,
        2,
    )
    seen = wait_for(lambda: (a := agent_status().get("policy", {})).get("rev_available") == new_rev and a, 90, 3) or {}
    view = policy_view()
    check(
        "sensor control channel down: the new policy is delivered and verified, reported as NOT applied",
        bool(new_rev)
        and seen.get("verify_failures") == 0
        and view.get("in_sync") is False
        and view["applied"]["rev"] == applied_before,
        {
            "desired": new_rev,
            "agent_rev_available": seen.get("rev_available"),
            "agent_error": seen.get("last_error"),
            "api_in_sync": view.get("in_sync"),
            "api_applied": view.get("applied"),
        },
    )
    subprocess.run(["docker", "start", CONTROL], capture_output=True)
    synced = wait_for(lambda: synced_after(applied_before), 150, 3)
    check(
        "sensor control channel back: agentd applies the deferred policy",
        bool(synced) and (synced or {}).get("desired", {}).get("rev") == new_rev,
        {"desired": new_rev, "applied": (synced or policy_view()).get("applied")},
    )

    # Archiving the custom policy: the device falls back to the base policy (no telemetry_pack: the
    # agent's embedded pack again) and converges.
    rev = (synced or {}).get("desired", {}).get("rev")
    admin.post(f"/api/policies/{coll['id']}/archive").raise_for_status()
    synced = wait_for(lambda: synced_after(rev), 150, 3)
    eff = effective()
    dc = next(t for t in eff["types"] if t["type"] == "data_collection")
    check(
        "after archiving it, the device falls back to the base policy and the agent converges",
        bool(synced) and dc["policy"]["is_base"] is True and "telemetry_pack" not in kinds_of(eff),
        {
            "desired": (synced or policy_view()).get("desired", {}).get("rev"),
            "applied": (synced or policy_view()).get("applied"),
            "data_collection": dc["why"],
        },
    )

    # --- signed actions executed, results back through the action_result feed
    def finished(action_id: str) -> dict[str, Any] | None:
        # terminal AND the agent's action_result row arrived (the ack carries no result data)
        a = admin.get(f"/api/actions/{action_id}").json()
        terminal = a["state"] in ("succeeded", "failed", "rejected", "expired", "cancelled")
        return a if terminal and (a["state"] == "expired" or "result_status" in a["result"]) else None

    lq = admin.post(
        f"/api/devices/{device_id}/actions",
        {
            "app_id": "LiveQuery",
            "kind": "LiveQuery",
            "payload": {"sql": "SELECT name, version FROM os_version"},
            "reason": "e2e live query",
        },
    ).json()
    lq_done = wait_for(lambda: finished(lq["id"]), 120, 3) or admin.get(f"/api/actions/{lq['id']}").json()
    check(
        "LiveQuery signed, executed and its result recorded",
        lq_done["state"] == "succeeded" and lq_done["result"].get("result_data_bytes", 0) > 0,
        {
            "state": lq_done["state"],
            "events": [e["to"] for e in lq_done.get("events", [])],
            "result": {k: v for k, v in lq_done["result"].items() if k != "result_message"},
        },
    )

    live_response(args, admin, device_id, ca)
    live_discover(admin, outsider, device_id)

    iso = admin.post(
        f"/api/devices/{device_id}/actions",
        {"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "e2e isolation"},
    ).json()
    iso_done = wait_for(lambda: finished(iso["id"]), 120, 3) or admin.get(f"/api/actions/{iso['id']}").json()
    dev_after = admin.get(f"/api/devices/{device_id}").json()
    check(
        "isolation without an isolation helper is not reported as isolated",
        iso_done["state"] in ("failed", "rejected") and dev_after["isolation_state"] == "not_isolated",
        {
            "state": iso_done["state"],
            "isolation_state": dev_after["isolation_state"],
            "reason": iso_done["result"].get("result_reason"),
        },
    )

    rc = admin2.post(
        f"/api/devices/{device_id}/actions",
        {
            "app_id": "CORE",
            "kind": "RunCommands",
            "payload": {"commands": ["collect_triage"]},
            "reason": "e2e four eyes",
        },
    ).json()
    time.sleep(8)
    undelivered = admin.get(f"/api/actions/{rc['id']}").json()["state"]
    # The requester cannot approve its own request; admin3, independent of it, can. (Accounts the same admin
    # has just provisioned are refused as a pair: the R4-01 check above.)
    refused = admin2.post(f"/api/actions/{rc['id']}/approve")
    approved = admin3.post(f"/api/actions/{rc['id']}/approve")
    rc_done = wait_for(lambda: finished(rc["id"]), 120, 3) or admin.get(f"/api/actions/{rc['id']}").json()
    check(
        "four-eyes: waits for an independent admin (the requester cannot approve itself), then the agent reports",
        undelivered == "requested"
        and refused.status_code == 403
        and approved.status_code == 200
        and rc_done["state"] != "requested",
        {
            "before_approval": undelivered,
            "self_approval_refused": refused.status_code,
            "approve": approved.status_code,
            "final": rc_done["state"],
            "reason": rc_done["result"].get("result_reason"),
        },
    )

    # --- detection -> alert -> investigation -> triage, with the sensor emulator feeding agentd
    emu = run_emulator(args)
    check(
        "sensor emulator: agentd acknowledged every sensor message",
        emu.returncode == 0,
        {"exit": emu.returncode, "answers": emu.stdout.strip().splitlines(), "stderr": emu.stderr[-300:]},
    )

    def sensor_alert() -> dict[str, Any] | None:
        return next((a for a in admin.get("/api/alerts").json()["items"] if a["title"] == "E2E Reverse Shell"), None)

    alert = wait_for(sensor_alert, 90, 3)
    # agentd acknowledges a message it cannot parse too (it only counts it): the counters say whether the
    # stand-in still speaks the agent's sensor wire.
    link = agent_status().get("sensor") or {}
    check(
        "sensor emulator: agentd parsed every sensor message (no invalid, unsupported or unknown ones)",
        link.get("invalid_messages", 0) == 0
        and link.get("unsupported_version_messages", 0) == 0
        and link.get("unknown_type_messages", 0) == 0
        and link.get("unknown_type_events", 0) == 0,
        {
            k: link.get(k)
            for k in (
                "state",
                "invalid_messages",
                "unsupported_version_messages",
                "unknown_type_messages",
                "unknown_type_events",
                "wire_versions",
            )
        },
    )
    check(
        "sensor alert reached the platform as one alert with its context",
        bool(alert)
        and alert["severity"] == "high"
        and alert["source"] == "detection"
        and alert["mitre"] == ["T1059.004", "T1071"]
        and alert["summary"].get("pid") == "4300",
        alert and {k: alert.get(k) for k in ("severity", "source", "mitre", "status", "external_id")},
    )

    def search(body: dict[str, Any]) -> list[dict[str, Any]]:
        r = admin.post("/api/search/events", body)
        return r.json().get("items", []) if r.status_code == 200 else []

    nc = (
        wait_for(
            lambda: search(
                {"feed": "process_events", "filters": [{"field": "path", "op": "eq", "value": "/usr/bin/nc"}]}
            ),
            90,
            3,
        )
        or []
    )
    # Network, DNS and file rows ride low-priority telemetry batches behind the process ones (the agent's datafeed
    # sends alerts and process rows first): waiting only for `nc` raced them. Wait for the three as well.
    def other_feeds() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]] | None:
        got = (
            search(
                {"feed": "network_connections", "filters": [{"field": "remote_address", "op": "eq", "value": "198.51.100.66"}]}
            ),
            search({"feed": "dns_events", "filters": [{"field": "query", "op": "eq", "value": "e2e-evil.example"}]}),
            search({"feed": "file_events", "filters": [{"field": "target_path", "op": "eq", "value": "/tmp/x.sh"}]}),  # noqa: S108 - test data
        )
        return got if all(got) else None

    net, dns_rows, files = wait_for(other_feeds, 90, 3) or ([], [], [])
    ioc = admin.get("/api/search/ioc", params={"type": "domain", "value": "e2e-evil.example"}).json().get("hits", [])
    tree = admin.get(f"/api/devices/{device_id}/process-tree", params={"pid": 4300}).json()
    related = admin.get(f"/api/events/{alert['event_id']}/related").json() if alert else {}
    rel_feeds = sorted({e["feed"] for e in related.get("related", [])})
    check(
        "investigation: rows searchable by field, IOC across feeds, process tree and related events",
        len(nc) == 1
        and nc[0]["columns"]["cmdline"].startswith("nc -e")
        and len(net) == 1
        and len(dns_rows) == 1
        and len(files) == 1
        and {h["feed"] for h in ioc} == {"dns_events", "network_connections"}
        and [a["columns"]["path"] for a in tree.get("ancestors", [])] == ["/bin/bash"]
        and rel_feeds == ["network_connections", "process_events"],
        {
            "process": len(nc),
            "network": len(net),
            "dns": len(dns_rows),
            "file": len(files),
            "ioc_feeds": sorted(h["feed"] for h in ioc),
            "ancestors": [a["columns"]["path"] for a in tree.get("ancestors", [])],
            "related_feeds": rel_feeds,
            # where a missing feed stopped: the agent's datafeed counters per table (queued, local only,
            # dropped) and batches the gateway quarantined (2xx to the agent, so nothing else shows them)
            "agent_datafeed": (agent_status().get("datafeed") or {}).get("feeds"),
            "gateway_quarantine": evidence_sql(
                args, "SELECT reason, stage, left(error, 200) FROM feed_quarantine ORDER BY id DESC LIMIT 5"
            ),
        },
    )

    if alert:
        url = f"/api/alerts/{alert['id']}"
        admin.patch_json(url, {"status": "in_progress", "assignee_id": created["admin"]["id"]})
        admin.post(f"{url}/notes", {"body": "e2e: confirmed reverse shell from the lab emulator"})
        closed = admin.patch_json(url, {"status": "resolved", "resolution": "lab exercise"})
        detail = admin.get(url).json()
        check(
            "triage: assigned, noted and resolved, with history and audit",
            closed.status_code == 200
            and detail["status"] == "resolved"
            and len(detail["notes"]) == 1
            and [h["change"].get("status") for h in detail["history"] if "status" in h["change"]]
            == [["new", "in_progress"], ["in_progress", "resolved"]],
            {"status": detail["status"], "history": detail["history"], "notes": len(detail["notes"])},
        )
    leak = {
        "alerts": len(outsider.get("/api/alerts").json()["items"]),
        "search_device": outsider.post("/api/search/events", {"device_id": device_id}).status_code,
        "ioc": len(
            outsider.get("/api/search/ioc", params={"type": "domain", "value": "e2e-evil.example"}).json()["hits"]
        ),
        "alert_by_id": outsider.get(f"/api/alerts/{alert['id']}").status_code if alert else None,
    }
    check(
        "another tenant sees none of it (alerts, search, IOC, alert by id)",
        leak == {"alerts": 0, "search_device": 404, "ioc": 0, "alert_by_id": 404},
        leak,
    )

    # --- data lake and agent-side evidence
    rows = datalake(
        args,
        # uuid.UUID() round-trip: the value can only be a canonical UUID
        f"SELECT feed, count() FROM openedr.events WHERE device_id = '{uuid.UUID(device_id)}' "  # noqa: S608
        "GROUP BY feed ORDER BY feed FORMAT JSONCompact",
    )
    feeds = {f: int(n) for f, n in json.loads(rows)["data"]} if rows else {}
    check(
        "telemetry persisted in the data lake",
        feeds.get("os_version", 0) > 0
        and feeds.get("action_result", 0) >= 2
        and feeds.get("detections", 0) == 1
        and feeds.get("process_events", 0) == 3,
        feeds,
    )
    status = agent_status()
    # Rejections the agent counts that would mean a platform defect (17_sensor_wire/action.rs reasons).
    # Others ("disabled", "unavailable") are the agent's own local policy and are expected here.
    crypto = {
        "unsupported_version",
        "malformed",
        "unknown_key",
        "revoked_key",
        "bad_signature",
        "wrong_tenant",
        "wrong_device",
        "expired",
        "not_yet_valid",
        "ttl_too_long",
        "timeout_too_long",
        "replay",
    }
    rejections = status.get("commands", {}).get("security_rejections") or {}
    check(
        "agent: no signature/authorization rejections, no dead letters, same policy revision",
        not (set(rejections) & crypto)
        and status.get("telemetry", {}).get("batches_dead_lettered", -1) == 0
        and status.get("policy", {}).get("rev_applied") == (synced or {}).get("desired", {}).get("rev"),
        {"security_rejections": rejections, "telemetry": status.get("telemetry"), "policy": status.get("policy")},
    )

    state = {
        "device_id": device_id,
        "admin_username": created["admin"]["username"],
        "admin_mfa_secret": admin.mfa_secret,
        "admin_password": admin_pw,
        "rev": (synced or {}).get("desired", {}).get("rev"),
    }
    state_file = args.work / "scenario-state.json"
    state_file.write_text(json.dumps(state))
    os.chmod(state_file, 0o600)
    subprocess.run(["docker", "stop", "-t", "15", AGENT_NAME], capture_output=True)  # the platform goes down next
    return finish(args, "main")


def live_discover(admin: Console, outsider: Console, device_id: str) -> None:
    """Two library queries through the Live Discover run API on the real agent: one from the agent's
    own pack, one curated with a typed variable (the agent's own process must come back)."""
    library = {q["id"]: q for q in admin.get("/api/live-discover/library").json()["queries"]}
    runs = {}
    for ref, variables in (
        ("agent:linux/inv_os_kernel_identity", {}),
        ("hunt:ioc_cmdline_contains", {"text": "agentd.json"}),
    ):
        r = admin.post(
            "/api/live-discover/runs",
            {
                "query_ref": ref,
                "sql": library[ref]["sql"],
                "variables": variables,
                "target": {"device_ids": [device_id]},
                "reason": "e2e live discover",
            },
        )
        runs[ref] = r.json()["run"]["id"] if r.status_code == 201 else None

    def complete(run_id: str | None) -> dict[str, Any] | None:
        if run_id is None:
            return None
        view = admin.get(f"/api/live-discover/runs/{run_id}").json()
        return view if view.get("complete") else None

    views = {ref: wait_for(lambda run_id=run_id: complete(run_id), 180, 3) or {} for ref, run_id in runs.items()}
    os_view, proc_view = views["agent:linux/inv_os_kernel_identity"], views["hunt:ioc_cmdline_contains"]
    proc_rows = [dict(zip(proc_view.get("columns", []), r["values"], strict=False)) for r in proc_view.get("rows", [])]
    export = admin.get(f"/api/live-discover/runs/{runs['hunt:ioc_cmdline_contains']}/export.csv")
    leak = outsider.get(f"/api/live-discover/runs/{runs['hunt:ioc_cmdline_contains']}").status_code
    history = admin.get("/api/live-discover/runs", params={"mine": True}).json()
    check(
        "Live Discover: library queries on the real agent through the run API (rows, typed variable, CSV, isolation)",
        all(runs.values())
        and [d["outcome"] for d in os_view.get("devices", [])] == ["ok"]
        and os_view.get("total_rows", 0) >= 1
        and [d["outcome"] for d in proc_view.get("devices", [])] == ["ok"]
        and any(r.get("name") == "sensor-agentd" for r in proc_rows)
        and export.status_code == 200
        and export.text.count("sensor-agentd") >= 1
        and leak == 404
        and history.get("total", 0) >= 2,
        {
            "runs": runs,
            "os": {"devices": os_view.get("devices"), "columns": os_view.get("columns"), "rows": os_view.get("rows")},
            "process": {"devices": proc_view.get("devices"), "rows": proc_rows},
            "csv_lines": len(export.text.splitlines()),
            "other_tenant": leak,
        },
    )


def _env_lines(text: str, offline: bool = False) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if offline and line.startswith("# KEEP OFFLINE:"):
            line = line.split(":", 1)[1].strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def rotate_signing_keys(args: argparse.Namespace) -> dict[str, str]:
    """What an operator does at a rotation: each reserve key (already trusted by every agent) becomes
    current, a freshly generated key becomes the reserve, the signer restarts and re-signs whatever
    carries an old key id. Returns the new current key ids."""
    tag = os.environ.get("OPENEDR_VERSION", "e2e")
    env_file, offline_file = args.work / ".env", args.work / "signer-keys.offline"
    env, offline = _env_lines(env_file.read_text()), _env_lines(offline_file.read_text(), offline=True)
    fresh_text = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", f"openedr/signer:{tag}", "gen-keys"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    fresh = _env_lines(fresh_text, offline=True)
    changes: dict[str, str] = {}
    for purpose in ("ACTION", "POLICY", "UPDATE"):
        p = f"OPENEDR_SIGNER_{purpose}"
        changes[f"{p}_KEY"] = offline[f"{p}_NEXT_KEY"]
        changes[f"{p}_KEY_ID"] = env[f"{p}_NEXT_KEY_ID"]
        changes[f"{p}_NEXT_PUBLIC_KEY"] = fresh[f"{p}_NEXT_PUBLIC_KEY"]
        changes[f"{p}_NEXT_KEY_ID"] = fresh[f"{p}_NEXT_KEY_ID"]
    lines = [
        f"{line.split('=', 1)[0]}={changes[line.split('=', 1)[0]]}" if line.split("=", 1)[0] in changes else line
        for line in env_file.read_text().splitlines()
    ]
    env_file.write_text("\n".join(lines) + "\n")
    offline_file.write_text(fresh_text)  # the new reserve seeds, for the next rotation
    os.chmod(offline_file, 0o600)
    compose(args, "up", "-d", "--no-deps", "--force-recreate", "signer")
    compose(args, "run", "--rm", "--no-deps", "signer-keyrings")
    return {purpose: changes[f"OPENEDR_SIGNER_{purpose}_KEY_ID"] for purpose in ("ACTION", "POLICY", "UPDATE")}


def owner_sql(args: argparse.Namespace, sql: str) -> str:
    return compose(args, "exec", "-T", "postgres", "psql", "-U", "openedr", "-d", "openedr", "-tAc", sql).strip()


def evidence_sql(args: argparse.Namespace, sql: str) -> str:
    """owner_sql for evidence only: a failing query is reported, never ends the scenario."""
    try:
        return owner_sql(args, sql)
    except subprocess.CalledProcessError as exc:
        return f"query failed: {(exc.stderr or '').strip()[-200:]}"


def after_dr(args: argparse.Namespace) -> int:
    """The platform was destroyed and restored from backup: the same agent must carry on."""
    state = json.loads((args.work / "scenario-state.json").read_text())
    ca = args.work / "pki" / "ca.crt"
    admin = Console(args.console, ca, mfa_secret=state.get("admin_mfa_secret"))
    admin.login(state["admin_username"], state["admin_password"])
    device_id = state["device_id"]
    restored_at = admin.get(f"/api/devices/{device_id}").json()["last_status_at"]
    cfg = args.work / "agent-config"
    run_control(args, cfg)  # a restarted sensor: agentd realigns it with the active policy
    run_agent(args, cfg)  # same state volume: credentials from before the outage, no token

    def reported() -> dict[str, Any] | None:
        d = admin.get(f"/api/devices/{device_id}").json()
        return d if d["last_status_at"] and d["last_status_at"] > restored_at else None

    seen = wait_for(reported, 90)
    check(
        "after restore: the agent resumes its session without re-enrolling",
        bool(seen),
        {
            "before": restored_at,
            "after": seen and seen["last_status_at"],
            "devices": len(admin.get("/api/devices").json()["items"]),
        },
    )

    # The restored data lake keeps ingesting through its views: a new sensor alert and new rows.
    emu = run_emulator(args)

    def two_alerts() -> list[dict[str, Any]] | None:
        found = [a for a in admin.get("/api/alerts").json()["items"] if a["title"] == "E2E Reverse Shell"]
        return found if len(found) == 2 else None

    alerts_now = wait_for(two_alerts, 90, 3) or []

    def nc_execs() -> list[dict[str, Any]] | None:
        # events travel in low-priority telemetry batches, after the alert: wait for the second exec
        body = {"feed": "process_events", "filters": [{"field": "path", "op": "eq", "value": "/usr/bin/nc"}]}
        items = admin.post("/api/search/events", body).json().get("items", [])
        return items if len(items) == 2 else None

    execs = wait_for(nc_execs, 60, 3) or []
    check(
        "after restore: views and alerts still work (a new sensor alert, new typed rows)",
        emu.returncode == 0 and len(alerts_now) == 2 and len(execs) == 2,
        {"emulator_exit": emu.returncode, "alerts": len(alerts_now), "nc_execs": len(execs)},
    )

    def finished(action_id: str) -> dict[str, Any] | None:
        # terminal AND the agent's action_result row arrived (the ack carries no result data)
        a = admin.get(f"/api/actions/{action_id}").json()
        terminal = a["state"] in ("succeeded", "failed", "rejected", "expired", "cancelled")
        return a if terminal and (a["state"] == "expired" or "result_status" in a["result"]) else None

    lq = admin.post(
        f"/api/devices/{device_id}/actions",
        {
            "app_id": "LiveQuery",
            "kind": "LiveQuery",
            "payload": {"sql": "SELECT name, version FROM os_version"},
            "reason": "e2e after restore",
        },
    ).json()
    done = wait_for(lambda: finished(lq["id"]), 120, 3) or admin.get(f"/api/actions/{lq['id']}").json()
    check(
        "after restore: a new signed action verifies on the agent (same keys)",
        done["state"] == "succeeded",
        {"state": done["state"], "reason": done["result"].get("result_reason")},
    )
    policy = admin.get(f"/api/devices/{device_id}/policy").json()
    check(
        "after restore: desired and applied policy still match",
        policy.get("in_sync") is True,
        {"desired": (policy.get("desired") or {}).get("rev"), "applied": policy.get("applied")},
    )

    # --- signing key rotation: reserve -> current, fresh reserve; the agent keeps working
    old_rev = (admin.get(f"/api/devices/{device_id}/policy").json().get("desired") or {}).get("rev")
    new_ids = rotate_signing_keys(args)
    lq2 = admin.post(
        f"/api/devices/{device_id}/actions",
        {
            "app_id": "LiveQuery",
            "kind": "LiveQuery",
            "payload": {"sql": "SELECT name, version FROM os_version"},
            "reason": "e2e after key rotation",
        },
    ).json()
    done2 = wait_for(lambda: finished(lq2["id"]), 120, 3) or admin.get(f"/api/actions/{lq2['id']}").json()
    envelope_kid = owner_sql(args, f"SELECT envelope->>'keyId' FROM action WHERE id = '{uuid.UUID(lq2['id'])}'")  # noqa: S608 - uuid.UUID() canonical id

    def resigned() -> dict[str, Any] | None:
        view = admin.get(f"/api/devices/{device_id}/policy").json()
        desired = view.get("desired") or {}
        return view if view.get("in_sync") and desired.get("rev") != old_rev else None

    view = wait_for(resigned, 150, 3) or admin.get(f"/api/devices/{device_id}/policy").json()
    manifest_kid = owner_sql(args, f"SELECT key_id FROM device_policy WHERE device_id = '{uuid.UUID(device_id)}'")  # noqa: S608 - uuid.UUID() canonical id
    check(
        "key rotation: new envelopes and re-signed manifests use the promoted keys, and the agent accepts them",
        done2["state"] == "succeeded"
        and envelope_kid == new_ids["ACTION"]
        and manifest_kid == new_ids["POLICY"]
        and view.get("in_sync") is True
        and (view.get("desired") or {}).get("rev") != old_rev,
        {
            "action": done2["state"],
            "envelope_key_id_is_new": envelope_kid == new_ids["ACTION"],
            "manifest_key_id_is_new": manifest_kid == new_ids["POLICY"],
            "old_rev": old_rev,
            "new_rev": (view.get("desired") or {}).get("rev"),
            "in_sync": view.get("in_sync"),
        },
    )

    subprocess.run(["docker", "stop", "-t", "15", AGENT_NAME], capture_output=True)
    subprocess.run(["docker", "rm", "-f", AGENT_NAME], capture_output=True)
    dereg = run_agent(args, cfg, "deregister", detach=False)
    final = admin.get(f"/api/devices/{device_id}").json()["state"]
    check(
        "agent deregister retires the device",
        dereg.returncode == 0 and final == "deregistered",
        {"exit": dereg.returncode, "state": final},
    )
    return finish(args, "after-dr")


def finish(args: argparse.Namespace, phase: str) -> int:
    subprocess.run(["docker", "rm", "-f", AGENT_NAME, EMULATOR, CONTROL], capture_output=True)
    return finish_results(args.work, phase)


def finish_results(work: Path, phase: str) -> int:
    failed = [r["check"] for r in results if r["result"] != "PASS"]
    out = work / f"e2e-result-{phase}.json"
    out.write_text(json.dumps({"phase": phase, "checks": results, "failed": failed}, indent=2))
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed; evidence: {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
