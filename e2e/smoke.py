"""Stack smoke test WITHOUT the real agent (CI on every push; the agent repository is private).

A synthetic client speaks the agent contract over the real nginx agent port (TLS checked against the
platform CA): enrollment, status, a telemetry batch with a detection. Then the console API must
show the device, the alert and the searchable rows. It proves the deployed stack (images, nginx,
migrations, roles, signer, views) end to end; the real-agent proof is `scenario.py`.

usage: python e2e/smoke.py --work DIR --console URL --agent URL
"""

import argparse
import json
import os
import sys
import time
import uuid
import zlib
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scenario import Console, check, finish_results, new_password, wait_for

STATUS = (
    '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
    '<meta timestamp="t" softwareVersion="3.0.0"/><deviceId>{d}</deviceId><tenantId>{t}</tenantId>'
    '<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
    'rollbacks="0" chunkKinds="feature_flags,data_collection"/></cs:computerStatus>'
)
# Agent contract: 2xx removes a batch from the queue, 429/503 make the agent send the very same batch again after
# Retry-After (a slow or busy store answers 503 inside the gateway's time budget, by design: nothing is lost).
RESEND_STATUSES = (429, 503)
RESEND_ATTEMPTS = 6
RESEND_MAX_WAIT_S = 30.0


def send_batch(
    agent: httpx.Client,
    path: str,
    body: bytes,
    headers: dict[str, str],
    attempts: int = RESEND_ATTEMPTS,
    sleep=time.sleep,  # type: ignore[no-untyped-def]
) -> tuple[httpx.Response, list[int]]:
    """POST one telemetry batch the way the agent does: the same body and batch id again after a 429/503, at most
    ``attempts`` times (like e2e/load.py). Returns the last answer and every status seen, for the evidence."""
    statuses: list[int] = []
    for n in range(1, attempts + 1):
        r = agent.post(path, content=body, headers=headers)
        statuses.append(r.status_code)
        if r.status_code not in RESEND_STATUSES or n == attempts:
            return r, statuses
        try:
            wait = float(r.headers.get("retry-after", "1"))
        except ValueError:
            wait = 1.0
        print(f"  feed answered {r.status_code}, sending the same batch again in {wait:.0f} s", flush=True)
        sleep(min(max(wait, 0.0), RESEND_MAX_WAIT_S))
    raise AssertionError("unreachable")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent", required=True)
    args = p.parse_args()
    ca = args.work / "pki" / "ca.crt"
    # The supported deployment: one company per stack. The bootstrap administrator runs it (password
    # change and MFA enrolment at first login, like a real operator).
    admin = Console(args.console, ca)
    admin_pw = new_password()
    admin.login("root@platform", (args.work / "bootstrap.password").read_text().strip(), new_password=admin_pw)
    refused = admin.post("/api/tenants", {"slug": "smoke", "name": "Smoke", "admin_username": "admin"})
    check(
        "one company per stack: creating another tenant is refused",
        refused.status_code == 409,
        {"status": refused.status_code, "code": refused.json().get("error", {}).get("code")},
    )
    # The install page's list must answer directly: a prefix location in nginx once turned it into a
    # 301 -> 307 loop towards http:// without the port (fix/install-links-redirect).
    links = admin.get("/api/install-links")
    anon = httpx.get(f"{args.console}/api/install-links", verify=str(ca), timeout=30)
    check(
        "console: /api/install-links answers without a redirect (200 signed in, 401 anonymous)",
        links.status_code == 200 and anon.status_code == 401,
        {"signed_in": links.status_code, "anonymous": anon.status_code, "location": anon.headers.get("location")},
    )
    # This disposable stack has no license from SEGARK. Use the supported observation mode so
    # the synthetic client can enroll while the admission logic still evaluates its decision.
    admin.put("/api/license/enforcement", {"mode": "observe"}).raise_for_status()
    token = admin.post("/api/enrollment-tokens", {"name": "smoke", "max_uses": 2, "expires_in_days": 1}).json()

    agent = httpx.Client(base_url=args.agent, verify=str(ca), timeout=30)
    enrolled = agent.post(
        "/enroll",
        json={
            "registration_token": token["token"],
            "hostname": "smoke-host",
            "agent_version": "3.0.0",
            "arch": "x86_64",
        },
    )
    check(
        "synthetic client enrolls through nginx (TLS against the platform CA)",
        enrolled.status_code == 200,
        {"status": enrolled.status_code},
    )
    if enrolled.status_code != 200:
        return finish_results(args.work, "smoke")
    dev = enrolled.json()
    bearer = {"Authorization": f"Bearer {dev['session_bearer']}"}
    status = agent.post(
        f"/devices/{dev['device_id']}/status",
        headers=bearer,
        content=STATUS.format(d=dev["device_id"], t=dev["tenant_id"]),
    )
    now = int(time.time())
    items = [
        {
            "query": "process_events",
            "timestamp": now - 5,
            "columns": {
                "pid": "777",
                "parent": "1",
                "path": "/usr/bin/smoke-tool",
                "cmdline": "smoke-tool --x",
                "uid": "0",
                "time": str(now - 5),
                "eid": "smoke:1:0",
                "mode": "execve",
                "syscall": "execve",
            },
        },
        {
            "query": "detections",
            "timestamp": now - 4,
            "columns": {
                "alert_id": f"smoke-{uuid.uuid4().hex[:8]}",
                "schema": "1",
                "policy_id": "PROD-Smoke",
                "name": "Smoke Rule",
                "severity": "medium",
                "mitre": "T1059",
                "pid": "777",
                "ppid": "1",
                "exe": "/usr/bin/smoke-tool",
            },
        },
    ]
    raw = json.dumps({"batchId": 1, "items": items}).encode()
    feed, feed_statuses = send_batch(
        agent,
        f"/devices/{dev['device_id']}/feeds/scheduled_query",
        zlib.compress(raw),
        {
            **bearer,
            "Content-Type": "application/json",
            "Content-Encoding": "deflate",
            "X-Device-Id": dev["device_id"],
            "X-Tenant-Id": dev["tenant_id"],
            "X-Batch-Id": "1",
            "X-Uncompressed-Length": str(len(raw)),
        },
    )
    check(
        "status and a telemetry batch are accepted (durable 202)",
        status.status_code == 200 and feed.status_code == 202,
        {"status": status.status_code, "feed": feed.status_code, "feed_attempts": feed_statuses},
    )
    alert = wait_for(lambda: next(iter(admin.get("/api/alerts").json()["items"]), None), 30, 2)
    rows = (
        admin.post(
            "/api/search/events",
            {"feed": "process_events", "filters": [{"field": "path", "op": "eq", "value": "/usr/bin/smoke-tool"}]},
        )
        .json()
        .get("items", [])
    )
    check(
        "console API: the alert and the typed rows are there",
        bool(alert) and len(rows) == 1,
        {"alert": alert and alert["title"], "rows": len(rows)},
    )
    # Rate limiting is per device (the path), not per address: a noisy device is throttled, a second
    # device behind the same address is not.
    other = agent.post(
        "/enroll",
        json={
            "registration_token": token["token"],
            "hostname": "smoke-host-2",
            "agent_version": "3.0.0",
            "arch": "x86_64",
        },
    ).json()
    burst = [
        agent.get(f"/devices/{dev['device_id']}/commands/applications/CORE", headers=bearer).status_code
        for _ in range(120)
    ]
    calm = agent.get(
        f"/devices/{other['device_id']}/commands/applications/CORE",
        headers={"Authorization": f"Bearer {other['session_bearer']}"},
    ).status_code
    check(
        "per-device rate limit: the noisy device gets 429, another device on the same address does not",
        429 in burst and calm == 200,
        {"burst_429": burst.count(429), "burst_200": burst.count(200), "other": calm},
    )
    state = args.work / "scenario-state.json"
    state.write_text(
        json.dumps(
            {
                "device_id": dev["device_id"],
                "admin_username": "root@platform",
                "admin_password": admin_pw,
                "admin_mfa_secret": admin.mfa_secret,
            }
        )
    )
    os.chmod(state, 0o600)
    return finish_results(args.work, "smoke")


if __name__ == "__main__":
    sys.exit(main())
