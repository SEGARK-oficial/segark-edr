"""e2e/compose.tmpfs.yml: the CI `stack` job keeps the databases of its throwaway stack in tmpfs.

On the self-hosted pool the VM disk is shared with Rust builds and other stacks; every fsync waited for it (PR #208:
initdb 74 s, migrate up to 15.7 min, each two-row ClickHouse insert over 10 s, the gateway answering 503 for minutes).
The override must hit the very paths where deploy/docker-compose.yml keeps the data, and only when asked for (the HA
failover test stops and restarts PostgreSQL and needs its volume)."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = yaml.safe_load((ROOT / "deploy/docker-compose.yml").read_text())["services"]
TMPFS = yaml.safe_load((ROOT / "e2e/compose.tmpfs.yml").read_text())["services"]


def _data_target(service: str, volume: str) -> str:
    for spec in DEPLOY[service]["volumes"]:
        source, target = str(spec).split(":")[:2]
        if source == volume:
            return target
    raise AssertionError(f"{service} has no {volume} volume")


def test_tmpfs_override_replaces_exactly_the_data_volumes() -> None:
    expected = {
        "postgres": _data_target("postgres", "pg-data"),
        "clickhouse": _data_target("clickhouse", "ch-data"),
    }
    assert set(TMPFS) == set(expected)
    for service, target in expected.items():
        # Compose merges volumes by target: same target, so the named volume is replaced, not mounted twice.
        assert TMPFS[service]["volumes"] == [{"type": "tmpfs", "target": target}]


def test_tmpfs_is_opt_in_and_the_ci_stack_turns_it_on() -> None:
    run = (ROOT / "e2e/run.sh").read_text()
    assert 'if [[ "${E2E_DB_TMPFS:-0}" == 1 ]]; then COMPOSE_FILE+=":$ROOT/e2e/compose.tmpfs.yml"; fi' in run
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    step = next(s for s in jobs["stack"]["steps"] if s.get("run") == "e2e/run.sh ci-smoke")
    assert step["env"]["E2E_DB_TMPFS"] == "1"
    # The HA failover test (stops and restarts PostgreSQL) keeps the real volumes.
    assert "compose.tmpfs" not in (ROOT / "deploy/ha/failover-test.sh").read_text()
