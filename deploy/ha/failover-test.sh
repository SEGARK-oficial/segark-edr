#!/usr/bin/env bash
# Failover test of the HA overlay on an e2e stack: real containers, real failures, PASS/FAIL.
#
#   E2E_PROJECT=openedr-ha E2E_WORK=/tmp/openedr-ha OPENEDR_VERSION=ha \
#   E2E_AGENT_PORT=19480 E2E_CONSOLE_PORT=19843 E2E_EDGE_SUBNET=172.31.246.0/24 \
#     deploy/ha/failover-test.sh [all|up|test|status|down]
#
# up      e2e/run.sh up (images, PKI, secrets, bootstrap), add a generated replication password to
#         the stack's .env (never printed), apply compose.ha.yml, wait for the standby to stream
# test    e2e/ha_check.py: gateway replica kill, api replica kill, PostgreSQL failover (clean stop),
#         fail-back, PostgreSQL failover (SIGKILL), fail-back, PostgreSQL silent loss (network cut,
#         then fenced), fail-back; HA_PHASES overrides the list
# status  containers and replication state
# down    remove the stack, including the HA services and volumes
# all     up + test (the stack is left running; then `down`)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PROJECT=${E2E_PROJECT:-openedr-e2e}
WORK=${E2E_WORK:-$ROOT/e2e/.work}
TAG=${OPENEDR_VERSION:-e2e}
AGENT_PORT=${E2E_AGENT_PORT:-19080}
CONSOLE_PORT=${E2E_CONSOLE_PORT:-19443}
case "$PROJECT" in openedr-*) ;; *) echo "E2E_PROJECT must start with openedr- (shared Docker host)" >&2; exit 2 ;; esac
export E2E_PROJECT=$PROJECT E2E_WORK=$WORK OPENEDR_VERSION=$TAG
# Several containers, one process each: the test is about replicas, not uvicorn workers.
export OPENEDR_GATEWAY_WORKERS=${OPENEDR_GATEWAY_WORKERS:-1} OPENEDR_API_WORKERS=${OPENEDR_API_WORKERS:-1}
export COMPOSE_PROJECT_NAME=$PROJECT COMPOSE_ENV_FILES=$WORK/.env
export COMPOSE_FILE="$ROOT/deploy/docker-compose.yml:$ROOT/e2e/compose.e2e.yml:$ROOT/deploy/ha/compose.ha.yml"
export SIGNER_IMAGE="openedr/signer:$TAG"  # built or pulled by e2e/run.sh up
# shellcheck source=common.sh
. "$ROOT/deploy/ha/common.sh"

up() {
  "$ROOT/e2e/run.sh" up      # sets its own COMPOSE_FILE (base + e2e), bootstraps root@platform
  if ! grep -q '^OPENEDR_PG_REPLICATION_PASSWORD=' "$WORK/.env"; then
    local pw
    pw=$(docker run --rm --network none "openedr/backend:$TAG" \
      python -c 'from openedr.secret_policy import generate_secret; print(generate_secret())')
    [ "${#pw}" -ge 32 ] || die "could not generate the replication password"
    (umask 077 && printf 'OPENEDR_PG_REPLICATION_PASSWORD=%s\n' "$pw" >> "$WORK/.env")
    unset pw
    log "replication password generated into $WORK/.env"
  fi
  log "applying compose.ha.yml"
  dc up -d --no-build --wait
  until_ok 300 "postgres-replica to stream" standby_caught_up postgres "$SLOT"
  status
}

status() {
  dc ps --format '{{.Name}}\t{{.Status}}'
  local s
  for s in postgres postgres-replica; do
    if running "$s" && [ "$(in_recovery "$s")" = f ]; then
      log "primary: $s"
      replication_status "$s"
    fi
  done
}

test_() {
  (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/ha_check.py" --work "$WORK" \
    --console "https://127.0.0.1:$CONSOLE_PORT" --agent "https://127.0.0.1:$AGENT_PORT" \
    --phases "${HA_PHASES:-gateway,api,postgres,failback,postgres-kill,failback,postgres-partition,failback}")
}

down() {
  if [ -f "$WORK/.env" ]; then
    dc --profile ha-tools down -v --remove-orphans || true
  fi
  "$ROOT/e2e/run.sh" down
}

case "${1:-all}" in
  up) up ;;
  test) test_ ;;
  status) status ;;
  down) down ;;
  all) up && test_ ;;
  *) echo "usage: $0 [all|up|test|status|down]" >&2; exit 2 ;;
esac
