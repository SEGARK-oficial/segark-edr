"""Several uvicorn workers per container: one scrape must add up every worker (observability review)."""

import os
import subprocess
import sys
from pathlib import Path

WORKER = """
from openedr.metrics import FEED_BATCHES
FEED_BATCHES.labels("accepted").inc(3)
"""
SCRAPE = """
from openedr.http import metrics_response
body = metrics_response().body.decode()
print([l for l in body.splitlines() if l.startswith('openedr_gateway_feed_batches_total{')][0])
print('signer_in_gateway=' + str('openedr_signer_pending_actions' in body))
"""


def _run(code: str, env: dict[str, str]) -> str:
    return subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[1],
    ).stdout


def test_one_scrape_sums_every_worker(tmp_path):
    env = {**os.environ, "PROMETHEUS_MULTIPROC_DIR": str(tmp_path / "prom")}
    for _ in range(2):  # two worker processes
        _run(WORKER, env)
    out = _run(SCRAPE, env)  # a third process answers the scrape
    assert 'openedr_gateway_feed_batches_total{result="accepted"} 6.0' in out
    assert "signer_in_gateway=False" in out  # API-only gauges are not exported by the gateway
