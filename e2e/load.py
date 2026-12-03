"""Ingest load test through the real nginx agent port (synthetic devices, NOT the agent).

N devices enrol with one token, then each sends B telemetry batches of R `process_events` rows, all
devices at once, each device at 4 batches/s (under nginx's 5 r/s per-device limit, like the agent's
own pacing). A 429/503 is retried after Retry-After with the same body, as the agent does: the rows'
event ids come from their `eid`, so a retry never duplicates. Then the test waits until every row is
searchable (IOC index, `uniqExact(event_id)`) and checks the service levels in docs/OPERATIONS.md:

* no row lost or duplicated;
* p95 of the accept latency (202) under 1 s;
* every row searchable less than 60 s after the last batch was accepted.

usage: python e2e/load.py --work DIR --console URL --agent URL [--devices 40 --batches 15 --rows 100]
"""

import argparse
import asyncio
import json
import statistics
import sys
import time
import uuid
import zlib
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scenario import Console, check, finish_results

SLO_P95_S = 1.0
SLO_LAG_S = 60.0


def _batch(device: dict[str, Any], run: str, n: int, rows: int, now: int) -> tuple[bytes, dict[str, str]]:
    items = [
        {
            "query": "process_events",
            "timestamp": now,
            "columns": {
                "pid": str(10_000 + i),
                "parent": "1",
                "path": f"/opt/load/{run}/tool",
                "cmdline": f"tool --batch {n} --row {i}",
                "uid": "0",
                "time": str(now),
                "eid": f"load:{run}:{n}:{i}",
                "mode": "execve",
                "syscall": "execve",
            },
        }
        for i in range(rows)
    ]
    raw = json.dumps({"batchId": n, "items": items}).encode()
    headers = {
        "Authorization": f"Bearer {device['session_bearer']}",
        "Content-Type": "application/json",
        "Content-Encoding": "deflate",
        "X-Device-Id": device["device_id"],
        "X-Tenant-Id": device["tenant_id"],
        "X-Batch-Id": str(n),
        "X-Uncompressed-Length": str(len(raw)),
    }
    return zlib.compress(raw), headers


async def _device(
    client: httpx.AsyncClient, device: dict[str, Any], run: str, batches: int, rows: int, stats: dict[str, Any]
) -> None:
    for n in range(1, batches + 1):
        body, headers = _batch(device, run, n, rows, int(time.time()))
        started = time.perf_counter()
        for _attempt in range(20):
            sent = time.perf_counter()
            try:
                r = await client.post(
                    f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers
                )
            except httpx.TransportError:
                stats["transport_errors"] += 1
                await asyncio.sleep(1)
                continue
            if r.status_code == 202:
                stats["latency"].append(time.perf_counter() - sent)
                break
            stats["status"][r.status_code] = stats["status"].get(r.status_code, 0) + 1
            if r.status_code not in (429, 503):
                break  # a rejected batch: counted, and the row check below fails
            await asyncio.sleep(float(r.headers.get("retry-after", "1")))
        stats["last_accept"] = time.perf_counter()
        await asyncio.sleep(max(0.0, 0.25 - (time.perf_counter() - started)))  # 4 batches/s per device


async def _enroll(client: httpx.AsyncClient, token: str, count: int, run: str) -> list[dict[str, Any]]:
    sem = asyncio.Semaphore(8)

    async def one(i: int) -> dict[str, Any]:
        async with sem:
            r = await client.post(
                "/enroll",
                json={
                    "registration_token": token,
                    "hostname": f"load-{run}-{i}",
                    "agent_version": "3.0.0",
                    "arch": "x86_64",
                },
            )
            r.raise_for_status()
            return r.json()

    return await asyncio.gather(*(one(i) for i in range(count)))


async def _run(args: argparse.Namespace, token: str, run: str) -> tuple[list[dict[str, Any]], dict[str, Any], float]:
    ca = str(args.work / "pki" / "ca.crt")
    limits = httpx.Limits(max_connections=args.devices + 10, max_keepalive_connections=args.devices + 10)
    async with httpx.AsyncClient(base_url=args.agent, verify=ca, timeout=30, limits=limits) as client:
        devices = await _enroll(client, token, args.devices, run)
        stats: dict[str, Any] = {"latency": [], "status": {}, "transport_errors": 0, "last_accept": 0.0}
        started = time.perf_counter()
        await asyncio.gather(*(_device(client, d, run, args.batches, args.rows, stats) for d in devices))
        return devices, stats, started


def _pct(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1)))]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--console", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--devices", type=int, default=40)
    p.add_argument("--batches", type=int, default=15)
    p.add_argument("--rows", type=int, default=100)
    args = p.parse_args()
    state = json.loads((args.work / "scenario-state.json").read_text())
    admin = Console(args.console, args.work / "pki" / "ca.crt", mfa_secret=state.get("admin_mfa_secret"))
    admin.login(state["admin_username"], state["admin_password"])
    run = uuid.uuid4().hex[:10]
    token = admin.post(
        "/api/enrollment-tokens", {"name": f"load-{run}", "max_uses": args.devices, "expires_in_days": 1}
    ).json()["token"]

    devices, stats, started = asyncio.run(_run(args, token, run))
    sent_s = stats["last_accept"] - started
    expected = args.devices * args.batches * args.rows
    lat = stats["latency"]

    visible, lag = 0, None
    deadline = time.perf_counter() + 180
    while time.perf_counter() < deadline:
        hits = admin.get("/api/search/ioc", params={"type": "path", "value": f"/opt/load/{run}/tool"}).json()["hits"]
        visible = sum(h["hits"] for h in hits)
        if visible >= expected:
            lag = time.perf_counter() - stats["last_accept"]
            break
        time.sleep(1)

    summary = {
        "devices": len(devices),
        "batches_per_device": args.batches,
        "rows_per_batch": args.rows,
        "rows_expected": expected,
        "rows_searchable": visible,
        "send_duration_s": round(sent_s, 2),
        "rows_per_s": round(expected / sent_s, 1) if sent_s > 0 else None,
        "batches_per_s": round(len(lat) / sent_s, 1) if sent_s > 0 else None,
        "accept_latency_s": {
            "p50": round(_pct(lat, 50), 3),
            "p95": round(_pct(lat, 95), 3),
            "p99": round(_pct(lat, 99), 3),
            "max": round(max(lat), 3) if lat else None,
            "mean": round(statistics.fmean(lat), 3) if lat else None,
        },
        "retried_status": stats["status"],
        "transport_errors": stats["transport_errors"],
        "searchable_lag_s": round(lag, 1) if lag is not None else None,
    }
    (args.work / "load-summary.json").write_text(json.dumps(summary, indent=2))
    check(
        "load: every batch accepted (202), possibly after a retry",
        len(lat) == args.devices * args.batches,
        {"accepted": len(lat), "expected": args.devices * args.batches, "retried": stats["status"]},
    )
    check(
        "load: no row lost or duplicated (exact distinct count in the data lake)",
        visible == expected,
        {"searchable": visible, "expected": expected},
    )
    check(f"load: accept latency p95 < {SLO_P95_S} s", _pct(lat, 95) < SLO_P95_S, summary["accept_latency_s"])
    check(
        f"load: every row searchable < {SLO_LAG_S:.0f} s after the last accept",
        lag is not None and lag < SLO_LAG_S,
        {"lag_s": summary["searchable_lag_s"]},
    )
    print(json.dumps(summary, indent=2))
    return finish_results(args.work, "load")


if __name__ == "__main__":
    sys.exit(main())
