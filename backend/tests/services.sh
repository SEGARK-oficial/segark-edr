#!/usr/bin/env bash
# Throwaway PostgreSQL and ClickHouse for the test suite (credentials match tests/test.env).
# Data lives in tmpfs; `down` removes everything. Uses its own container names and ports.
set -euo pipefail
case "${1:-up}" in
  up)
    docker rm -f openedr-rem-pg openedr-rem-ch >/dev/null 2>&1 || true
    docker run -d --name openedr-rem-pg -e POSTGRES_USER=openedr -e POSTGRES_PASSWORD=test-only-pg-password \
      -e POSTGRES_DB=openedr_test -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql/data postgres:15-alpine >/dev/null
    docker run -d --name openedr-rem-ch -e CLICKHOUSE_USER=openedr -e CLICKHOUSE_PASSWORD=test-only-ch-password \
      -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -p 127.0.0.1:58123:8123 --ulimit nofile=262144:262144 \
      clickhouse/clickhouse-server:24.3-alpine >/dev/null
    for _ in $(seq 1 30); do
      if docker exec openedr-rem-pg pg_isready -U openedr >/dev/null 2>&1 \
         && curl -fs http://127.0.0.1:58123/ping >/dev/null 2>&1; then
        echo "test services ready"; exit 0
      fi
      sleep 1
    done
    echo "test services did not become ready" >&2; exit 1
    ;;
  down)
    docker rm -f openedr-rem-pg openedr-rem-ch >/dev/null 2>&1 || true
    ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
