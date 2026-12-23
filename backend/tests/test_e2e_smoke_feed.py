"""The CI smoke (e2e/smoke.py) sends its telemetry batch like the agent: the same batch again after a 429/503.

A gateway whose store is slow answers 503 + Retry-After inside its time budget (``feed_time_budget_s``), by design:
the agent keeps the batch and sends it again, nothing is lost. The smoke once took that single 503 as a failure (PR
#208, run 50867261600: the self-hosted host was saturated, the ClickHouse insert timed out twice, ``feed: 503``)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import httpx

E2E = Path(__file__).resolve().parents[2] / "e2e"
PATH = "/devices/d/feeds/scheduled_query"


def _smoke() -> ModuleType:
    sys.path.insert(0, str(E2E))  # smoke.py imports its helpers from scenario.py, next to it
    try:
        spec = importlib.util.spec_from_file_location("e2e_smoke", E2E / "smoke.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(E2E))


def _client(answers: list[httpx.Response], seen: list[httpx.Request]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answers.pop(0)

    return httpx.Client(base_url="https://gateway.test", transport=httpx.MockTransport(handler))


def test_smoke_sends_the_same_batch_again_after_503_and_429() -> None:
    smoke = _smoke()
    seen: list[httpx.Request] = []
    waits: list[float] = []
    answers = [
        httpx.Response(503, headers={"Retry-After": "30"}, json={"error": {"code": "storage_unavailable"}}),
        httpx.Response(429, headers={"Retry-After": "2"}),
        httpx.Response(202, json={"accepted": 2, "invalid": 0}),
    ]
    with _client(answers, seen) as agent:
        r, statuses = smoke.send_batch(agent, PATH, b"batch-1", {"X-Batch-Id": "1"}, sleep=waits.append)
    assert r.status_code == 202
    assert statuses == [503, 429, 202]
    assert waits == [30.0, 2.0]  # Retry-After honoured
    # The very same batch each time: body and batch id (the gateway's deduplication key).
    assert [q.content for q in seen] == [b"batch-1"] * 3
    assert [q.headers["X-Batch-Id"] for q in seen] == ["1"] * 3


def test_smoke_does_not_resend_a_rejected_batch() -> None:
    smoke = _smoke()
    seen: list[httpx.Request] = []
    with _client([httpx.Response(400, json={"error": {"code": "invalid_request"}})], seen) as agent:
        r, statuses = smoke.send_batch(agent, PATH, b"bad", {}, sleep=lambda _s: None)
    assert (r.status_code, statuses, len(seen)) == (400, [400], 1)


def test_smoke_gives_up_after_the_attempts_and_caps_the_wait() -> None:
    smoke = _smoke()
    seen: list[httpx.Request] = []
    waits: list[float] = []
    answers = [httpx.Response(503, headers={"Retry-After": "600"}) for _ in range(smoke.RESEND_ATTEMPTS)]
    with _client(answers, seen) as agent:
        r, statuses = smoke.send_batch(agent, PATH, b"b", {}, sleep=waits.append)
    # A store that never comes back still fails the check: the last 503 is what the smoke sees.
    assert r.status_code == 503
    assert statuses == [503] * smoke.RESEND_ATTEMPTS
    assert waits == [smoke.RESEND_MAX_WAIT_S] * (smoke.RESEND_ATTEMPTS - 1)
