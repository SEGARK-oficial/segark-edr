# ruff: noqa: S603, S607, S108 - drives docker with fixed argument lists; /tmp is inside the throwaway host
"""End-to-end check of the thin installer (docs/features/installer.md) against a running stack.

Real artifacts only: a payload signed by the agent's own ``release/sign.sh`` (throwaway release key),
the platform's API, nginx and gateway, the generated script run in a plain Debian container (no
systemd, no --privileged) through the exact one-line command the console shows, the payload's real
``sensor-installer`` (``--dry-run`` and ``--root``), the real ``device_isolation``/``sensor-updater``
on the generated configs, and the real ``sensor-agentd`` enrolling with the single-use credential the
script delivered. Evidence: ``<work>/e2e-result-installer.json``. Secrets are never printed.

usage: python e2e/installer.py --work DIR --project NAME --console URL --agent URL
           --payload payload-<v>-<arch>.tar.gz --release-key release-key.pub.hex --agent-image IMAGE --host-image IMAGE
The stack must run with OPENEDR_AGENT_RELEASE_PUBLIC_KEYS=["<that key>"] (see docs/features/installer.md).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scenario import (
    CONTAINER_DELETE,
    CONTAINER_OVERLAY,
    Console,
    check,
    compose,
    finish_results,
    merge,
    new_password,
    wait_for,
)


def docker(*cmd: str, check_rc: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *cmd], capture_output=True, text=True, check=check_rc)


def tail(text: str, n: int = 6) -> list[str]:
    return [line for line in text.strip().splitlines() if line.strip()][-n:]


def login(args: argparse.Namespace) -> Console:
    """The bootstrap platform administrator (password change and MFA at first login, kept for reruns)."""
    ca = args.work / "pki" / "ca.crt"
    state = args.work / "installer-state.json"
    if state.exists():
        saved = json.loads(state.read_text())
        root = Console(args.console, ca, mfa_secret=saved["mfa_secret"])
        root.login("root@platform", saved["password"])
        return root
    root = Console(args.console, ca)
    password = new_password()
    root.login("root@platform", (args.work / "bootstrap.password").read_text().strip(), new_password=password)
    state.write_text(json.dumps({"password": password, "mfa_secret": root.mfa_secret}))
    os.chmod(state, 0o600)
    return root


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent", required=True, help="agent port URL as seen from this machine (TLS checked)")
    p.add_argument("--payload", type=Path, required=True)
    p.add_argument("--release-key", type=Path, required=True)
    p.add_argument("--agent-image", required=True)
    p.add_argument("--host-image", required=True)
    args = p.parse_args()
    ca = args.work / "pki" / "ca.crt"
    key = args.release_key.read_text().strip()
    host, agent_name = f"{args.project}-host", f"{args.project}-installer-agentd"
    hostname = f"web-{uuid.uuid4().hex[:6]}"
    root = login(args)

    def upload(data: bytes, name: str) -> httpx.Response:
        return root.http.post("/api/agent-releases", files={"file": (name, data)}, headers=root._h())

    # ---------------------------------------------------------------- releases
    payload = args.payload.read_bytes()
    known = {r["sha256"] for r in root.get("/api/agent-releases").json()["items"]}
    rerun = hashlib.sha256(payload).hexdigest() in known  # the stack already has it (second run)
    status = root.get("/api/install/status").json()
    codes = {g["code"] for g in status["gaps"]}
    if not rerun:
        check(
            "readiness: no release yet is a blocking gap", not status["ready"] and "no_release" in codes, status["gaps"]
        )
    tampered = bytearray(payload)
    tampered[len(tampered) // 2] ^= 0x01
    bad = upload(bytes(tampered), "tampered.tar.gz")
    check(
        "a tampered payload is refused at upload",
        bad.status_code == 400 and bad.json()["error"]["code"] == "invalid_release",
        {"status": bad.status_code, "reason": bad.json()["error"]["message"]},
    )
    up = upload(payload, args.payload.name)
    if rerun:
        release = next(r for r in root.get("/api/agent-releases").json()["items"] if r["sha256"] in known)
    else:
        release = up.json() if up.status_code == 201 else {}
    check(
        "the payload signed by the agent's release/sign.sh is verified and published",
        (up.status_code == 201 or rerun) and release.get("release_key") == key and release.get("active") is True,
        {k: release.get(k) for k in ("version", "arch", "mode", "size", "sha256", "files", "binaries")} or up.text,
    )
    dup = upload(payload, args.payload.name)
    check("the same release cannot be registered twice", dup.status_code == 409, {"status": dup.status_code})
    status = root.get("/api/install/status").json()
    check("readiness: ready once a release exists", status["ready"], {"gaps": [g["code"] for g in status["gaps"]]})

    # ---------------------------------------------------------------- link and command
    token = root.post(
        "/api/enrollment-tokens",
        {
            "name": "installer-e2e",
            "group": "linux-servers",
            "tags": {"env": "e2e", "role": "web"},
            "max_uses": 5,
            "expires_in_days": 1,
        },
    ).json()
    link = root.post(
        "/api/install-links",
        {"enrollment_token_id": token["id"], "name": "installer e2e", "expires_in_hours": 2, "max_uses": 4},
    ).json()
    curl_cmd, wget_cmd = link["commands"]["curl"], link["commands"]["wget"]
    check(
        "the install command verifies the site CA and pins the SPKI (no -k, no | sh)",
        all(
            (
                "--pinnedpubkey" in c
                and ("--cacert" in c or "--ca-certificate" in c)
                and " -k" not in c
                and "| sh" not in c
            )
            for c in (curl_cmd, wget_cmd)
        ),
        {"curl": re.sub(r"oil_[A-Za-z0-9_-]+", "oil_<secret>", curl_cmd)},
    )

    # ---------------------------------------------------------------- the plain host
    docker("rm", "-f", host, agent_name)
    docker(
        "run",
        "-d",
        "--name",
        host,
        "--hostname",
        hostname,
        "--network",
        f"{args.project}_edge",
        "--security-opt",
        "no-new-privileges",
        "--label",
        "openedr.e2e=installer-host",
        args.host_image,
        check_rc=True,
    )

    def on_host(command: str) -> subprocess.CompletedProcess[str]:
        return docker("exec", host, "sh", "-c", command)

    def run(cmd: str, script_args: str) -> subprocess.CompletedProcess[str]:
        # The console's command, as root (no sudo in a container), with the script's own options.
        return on_host(cmd.replace('sudo sh "$F"', f'sh "$F" {script_args}'))

    no_systemd = run(curl_cmd, "--no-wait")
    check(
        "preflight: a host whose PID 1 is not systemd is refused (exit 29) before any download",
        no_systemd.returncode == 29 and "systemd" in no_systemd.stderr,
        {"exit": no_systemd.returncode, "stderr": tail(no_systemd.stderr, 2)},
    )
    dry = run(wget_cmd, "--dry-run --root /tmp/dry")
    check(
        "dry-run over GNU wget: pinned download, SHA-256, Ed25519 (openssl) and sensor-installer --dry-run",
        dry.returncode == 0
        and "SHA-256 do pacote conferido" in dry.stdout
        and "conferida (openssl)" in dry.stdout
        and "dry-run concluído" in dry.stdout,
        {"exit": dry.returncode, "stdout": tail(dry.stdout, 8), "stderr": tail(dry.stderr, 4)},
    )
    inst = run(curl_cmd, "--root /tmp/r --no-wait")
    check(
        "install --root over curl: the payload's sensor-installer installs it",
        inst.returncode == 0 and "instalado: agente" in inst.stdout,
        {"exit": inst.returncode, "stdout": tail(inst.stdout, 10), "stderr": tail(inst.stderr, 6)},
    )
    tree = on_host(
        "ls /tmp/r/opt/sensor-spl/bin; ls /tmp/r/etc/systemd/system | wc -l;"
        " ls /tmp/r/etc/sensor-spl /tmp/r/etc/sensor-spl/trust;"
        " stat -c '%a %s' /tmp/r/var/lib/sensor-spl/enroll.token;"
        " head -c 4 /tmp/r/var/lib/sensor-spl/enroll.token; echo;"
        " ls /var/tmp | grep -c openedr-install || true"
    )
    lines = tree.stdout.split()
    check(
        "the host has the binaries, units, site files and the 0600 single-use credential; no temp files left",
        {"sensor-installer", "sensor-agentd", "device_isolation", "sensor-updater"} <= set(lines)
        and {
            "agentd.json",
            "updater.json",
            "isolation.json",
            "ca.pem",
            "agentd-action-keys.json",
            "policy-keys.json",
            "sus-keys.json",
        }
        <= set(lines)
        and "oeg_" in lines
        and lines[-1] == "0",
        {"listing": [x for x in lines if not x.startswith("oeg_")]},
    )
    verify = on_host("/tmp/r/opt/sensor-spl/bin/sensor-installer verify --root /tmp/r")
    check(
        "sensor-installer verify: installed files match the record",
        verify.returncode == 0,
        {"exit": verify.returncode, "out": tail(verify.stdout + verify.stderr, 3)},
    )
    iso = on_host(
        "cat /tmp/r/etc/sensor-spl/isolation.json; /tmp/r/opt/sensor-spl/bin/device_isolation --enforce-boot "
        "--config /tmp/r/etc/sensor-spl/isolation.json --state-file /tmp/iso.state --dry-run"
    )
    check(
        "isolation.json (gateway address resolved on the host) is accepted by the real device_isolation",
        iso.returncode == 0 and "management_cidrs" in iso.stdout,
        {"exit": iso.returncode, "out": tail(iso.stdout + iso.stderr, 12)},
    )
    # The generated configs name absolute paths (/etc/sensor-spl/...): validate them in place, with the
    # agent's own binaries, in this throwaway host.
    # As on a real host after sensor-installer: the sensor-spl account, /etc/sensor-spl 0750
    # root:sensor-spl, the state directory; the services run as sensor-spl, so the checks do too.
    on_host(
        "cp -a /tmp/r/etc/sensor-spl /etc/sensor-spl && groupadd -r sensor-spl-ipc"
        " && useradd -r -M -U -G sensor-spl-ipc -s /usr/sbin/nologin sensor-spl"
        " && chgrp sensor-spl /etc/sensor-spl && chmod 0750 /etc/sensor-spl"
        " && install -d -o sensor-spl -g sensor-spl -m 0750 /var/lib/sensor-spl /var/lib/sensor-spl/downloads"
    )
    as_agent = "runuser -u sensor-spl -- /tmp/r/opt/sensor-spl/bin/"
    agentd_dry = on_host(f"{as_agent}sensor-agentd run --config /etc/sensor-spl/agentd.json --dry-run")
    check(
        "agentd.json (agent template + site overlay) passes the real sensor-agentd --dry-run",
        agentd_dry.returncode == 0,
        {"exit": agentd_dry.returncode, "out": tail(agentd_dry.stdout + agentd_dry.stderr, 14)},
    )
    upd = on_host(f"{as_agent}sensor-updater run --config /etc/sensor-spl/updater.json --dry-run")
    on_host(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test-sdd3-anchor -days 1"
        " -keyout /tmp/anchor.key -out /etc/sensor-spl/trust/anchors.pem 2>/dev/null"
    )
    upd_anchor = on_host(f"{as_agent}sensor-updater run --config /etc/sensor-spl/updater.json --dry-run")
    check(
        "updater.json: refused only for the missing SDD3 anchors (documented gap); valid once anchors exist",
        upd.returncode != 0 and upd_anchor.returncode == 0,
        {
            "without_anchors": {"exit": upd.returncode, "out": tail(upd.stdout + upd.stderr, 3)},
            "with_test_anchor": {"exit": upd_anchor.returncode, "out": tail(upd_anchor.stdout + upd_anchor.stderr, 6)},
        },
    )

    # ---------------------------------------------------------------- TLS refusals (no use consumed)
    wrong_pin = run(
        re.sub(r"sha256//[^';]+", "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", curl_cmd, count=2),
        "--no-wait",
    )
    no_ca = on_host(f"curl -fsS -o /dev/null '{link['url']}'")
    check(
        "TLS: a wrong pin (curl 90) or no site CA (curl 60) stops the command before any script runs",
        wrong_pin.returncode == 90 and no_ca.returncode == 60,
        {"wrong_pin_exit": wrong_pin.returncode, "no_ca_exit": no_ca.returncode},
    )

    # ---------------------------------------------------------------- the real agent enrolls with the grant
    cfg = args.work / "installer-agent-config"
    subprocess.run(["rm", "-rf", str(cfg)], check=True)
    docker("cp", f"{host}:/tmp/r/etc/sensor-spl", str(cfg), check_rc=True)
    docker("cp", f"{host}:/tmp/r/var/lib/sensor-spl/enroll.token", str(cfg / "enroll.token"), check_rc=True)
    agentd = json.loads((cfg / "agentd.json").read_text())
    merge(agentd, CONTAINER_OVERLAY)  # test-only: no systemd/eBPF/isolation helper in a container
    for path in CONTAINER_DELETE:
        node = agentd
        for k in path[:-1]:
            node = node.get(k, {})
        node.pop(path[-1], None)
    (cfg / "agentd.json").write_text(json.dumps(agentd, indent=2))
    for extra in ("updater.json", "isolation.json", "reputation.txt", "trust"):
        subprocess.run(["rm", "-rf", str(cfg / extra)], check=True)
    os.chmod(cfg / "enroll.token", 0o600)
    grant = (cfg / "enroll.token").read_text().strip()
    docker(
        "run",
        "-d",
        "--name",
        agent_name,
        "--hostname",
        hostname,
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
        args.agent_image,
        check_rc=True,
    )

    def device() -> dict[str, Any] | None:
        items = root.get("/api/devices").json()["items"]
        return next((d for d in items if d["hostname"] == hostname), None)

    dev = wait_for(device, 90)
    check(
        "the real sensor-agentd enrolled with the script's single-use credential, with the token's group and tags",
        bool(dev) and dev.get("group") == "linux-servers" and (dev.get("tags") or {}).get("role") == "web",
        {k: (dev or {}).get(k) for k in ("id", "hostname", "group", "tags", "agent_version")},
    )
    links = {x["id"]: x for x in root.get("/api/install-links").json()["items"]}
    audit = root.get("/api/audit", params={"action": "device.enroll", "limit": 20}).json()["items"]
    via_link = [a for a in audit if (a.get("detail") or {}).get("install_link") == link["id"]]
    check(
        "audit: downloads counted on the link and the enrollment names it",
        links[link["id"]]["uses"] == 3 and len(via_link) == 1,
        {"uses": links[link["id"]]["uses"], "enroll_events_via_link": len(via_link)},
    )
    agent = httpx.Client(base_url=args.agent, verify=str(ca), timeout=30)
    again = agent.post("/enroll", json={"registration_token": grant, "hostname": "rogue"})
    check(
        "the credential is single use: a second enrollment with it is refused",
        again.status_code == 403,
        {"status": again.status_code},
    )

    # ---------------------------------------------------------------- 404 sameness, revocation, logs, rate limit
    one = root.post(
        "/api/install-links", {"enrollment_token_id": token["id"], "name": "one shot", "max_uses": 1}
    ).json()
    one_path = one["url"].split(":", 2)[2].split("/", 1)[1]
    first = agent.get("/" + one_path)
    revoked = root.post("/api/install-links", {"enrollment_token_id": token["id"], "name": "to revoke"}).json()
    root.post(f"/api/install-links/{revoked['id']}/revoke")
    probes = {
        "exhausted": "/" + one_path,
        "revoked": "/" + revoked["url"].split(":", 2)[2].split("/", 1)[1],
        "unknown": f"/install/oil_{uuid.uuid4().hex}{uuid.uuid4().hex[:11]}.sh",
        "malformed": "/install/x.sh",
        "unrouted": "/install/nothing-here",
    }
    answers = {name: agent.get(path) for name, path in probes.items()}
    distinct = {(r.status_code, r.content) for r in answers.values()}
    check(
        "unknown, malformed, exhausted and revoked links get the very same 404 through nginx",
        first.status_code == 200 and len(distinct) == 1 and next(iter(distinct))[0] == 404,
        {name: r.status_code for name, r in answers.items()},
    )
    burst = [agent.get("/install/rate-limit-probe.sh").status_code for _ in range(160)]
    check("nginx rate-limits /install/ per address", 429 in burst, {"429": burst.count(429), "404": burst.count(404)})
    secret = re.compile(r"(oil|oeg)_[A-Za-z0-9_-]{43}")
    logs = {svc: compose(args, "logs", "--no-color", svc) for svc in ("nginx", "gateway", "api")}
    access = [line for line in logs["nginx"].splitlines() if '"uri":"/install/' in line]
    check(
        "no link secret or install credential in the nginx (access and error), gateway or API logs",
        bool(access)
        and all("[redacted]" in line for line in access)
        and not any(secret.search(t) for t in logs.values()),
        {"install_access_lines": len(access), "sample": access[-1][-150:] if access else None},
    )

    docker("rm", "-f", host, agent_name)
    subprocess.run(["rm", "-rf", str(cfg)], check=True)
    return finish_results(args.work, "installer")


if __name__ == "__main__":
    sys.exit(main())
