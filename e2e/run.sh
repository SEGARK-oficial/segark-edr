#!/usr/bin/env bash
# End-to-end test with the REAL SEGARK agent (see e2e/README.md).
#
#   AGENT_IMAGE=openedr/sensor-agentd-e2e:2a8bec57e339 e2e/run.sh [up|scenario|down]
#
# up        build images, generate PKI/secrets/keys into $E2E_WORK, start the stack, bootstrap
#           (single company; E2E_MULTI_TENANT=true for the experimental mode the scenario needs)
# scenario  run e2e/scenario.py against it (writes $E2E_WORK/e2e-result-main.json)
# smoke     a synthetic client (NOT the agent) through nginx: enroll, status, feed; console API checks
# load      N synthetic devices at once: no loss, accept latency and time-to-searchable (e2e/load.py)
# ci-smoke  up + smoke + console + dr without the agent phase (CI on every push)
# console   the web console's Playwright spec (web/tests/e2e) against the stack, as the scenario's admin
# dr        disaster recovery: backup, destroy the volumes, start an EMPTY stack, restore, compare
#           row counts, verify the audit chain, then scenario.py --phase after-dr: the real agent resumes
#           with its old state, runs a new signed action, and deregisters
# live-discover  run every Live Discover library query on the real agent (after `scenario`) and record
#           the outcome per query in backend/openedr/data/live_discover_validation.json (+ library)
# docs-screenshots DIR  the documentation screenshots (docs/docs-screenshots.md): up with the docs tenant,
#           e2e/docs_seed.py (synthetic devices, alerts, policies, rings...), its stand-in agent, then
#           web/scripts/docs-screenshots.mjs writes the PNGs into DIR
# down      remove the stack, its volumes and the agent state volume
# (no argument = up + scenario + console + dr; the stack is left running for inspection)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT=${E2E_PROJECT:-openedr-e2e}
WORK=${E2E_WORK:-$ROOT/e2e/.work}
AGENT_IMAGE=${AGENT_IMAGE:-openedr/sensor-agentd-e2e:2a8bec57e339}
TAG=${OPENEDR_VERSION:-e2e}
export OPENEDR_VERSION=$TAG
AGENT_PORT=${E2E_AGENT_PORT:-19080}
CONSOLE_PORT=${E2E_CONSOLE_PORT:-19443}
EDGE_SUBNET=${E2E_EDGE_SUBNET:-172.31.252.0/24}  # per-stack, so several stacks can coexist
case "$PROJECT" in openedr-*) ;; *) echo "E2E_PROJECT must start with openedr- (shared Docker host)" >&2; exit 2 ;; esac

export COMPOSE_PROJECT_NAME=$PROJECT COMPOSE_ENV_FILES=$WORK/.env
export COMPOSE_FILE="$ROOT/deploy/docker-compose.yml:$ROOT/e2e/compose.e2e.yml"
export SIGNER_IMAGE="openedr/signer:$TAG"  # the signer Compose runs (built or pulled by `up`)
dc() { docker compose "$@"; }

up() {
  mkdir -p "$WORK" && chmod 700 "$WORK"
  if [[ "${E2E_SKIP_BUILD:-0}" != 1 ]]; then  # E2E_SKIP_BUILD=1 reuses openedr/{backend,nginx,signer}:$TAG
    docker build -q -t "openedr/backend:$TAG" "$ROOT/backend" >/dev/null
    docker build -q -t "openedr/nginx:$TAG" -f "$ROOT/deploy/nginx/Dockerfile" "$ROOT" >/dev/null
    if [[ -f "$ROOT/signer/Cargo.toml" && -z "${E2E_SIGNER_IMAGE:-}" ]]; then  # private repository: from source
      docker build -q -t "openedr/signer:$TAG" "$ROOT/signer" >/dev/null
    else  # public tree: the prebuilt signer image (E2E_SIGNER_IMAGE, else the Compose default)
      signer_ref=${E2E_SIGNER_IMAGE:-$(sed -n 's/^ *image: ${SIGNER_IMAGE:-\([^}]*\)}.*$/\1/p' "$ROOT/deploy/docker-compose.yml" | head -n 1)}
      docker pull -q "$signer_ref" >/dev/null && docker tag "$signer_ref" "openedr/signer:$TAG"
    fi
  fi
  if [[ ! -f "$WORK/.env" ]]; then
    # A fresh .env means fresh passwords: whatever an earlier run of this project left behind (a CI checkout
    # wipes e2e/.work but not Docker) holds the old ones and would refuse them ("password authentication
    # failed"). Nothing can use those leftovers without their .env, so they go.
    purge_project
    pins=$("$ROOT/deploy/pki/gen-server-cert.sh" "$WORK/pki" openedr-gateway 127.0.0.1)
    primary=$(sed -n 's/^spki_pin_primary=//p' <<<"$pins"); reserve=$(sed -n 's/^spki_pin_reserve=//p' <<<"$pins")
    [[ $primary =~ ^[0-9a-f]{64}$ && $reserve =~ ^[0-9a-f]{64}$ ]] || { echo "could not compute SPKI pins" >&2; exit 1; }
    umask 077
    {
      echo "OPENEDR_VERSION=$TAG"
      echo "OPENEDR_ENVIRONMENT=production"
      echo "OPENEDR_TLS_DIR=$WORK/pki"
      echo "OPENEDR_AGENT_BIND=127.0.0.1"
      echo "OPENEDR_AGENT_PORT=$AGENT_PORT"
      echo "OPENEDR_CONSOLE_PORT=$CONSOLE_PORT"
      echo "OPENEDR_EDGE_SUBNET=$EDGE_SUBNET"
      echo "OPENEDR_NGINX_USER=$(id -u):$(id -g)"   # owner of the generated server.key (0600)
      # The real-agent scenario also checks isolation between two companies, so it enables the
      # experimental multi-tenant mode; the CI smoke runs the supported one-company stack.
      echo "OPENEDR_MULTI_TENANT=${E2E_MULTI_TENANT:-false}"  # the supported mode: one company per stack
      # Four eyes: accounts become independent of their creator after this window (production: 24 h).
      # Short here so the scenario can show both the refusal (R4-01) and an independent approval.
      echo "OPENEDR_FOUR_EYES_INDEPENDENCE_S=${E2E_FOUR_EYES_INDEPENDENCE_S:-60}"
      echo "OPENEDR_PUBLIC_GATEWAY_URL=${E2E_PUBLIC_GATEWAY_URL:-https://openedr-gateway:8443}"
      echo "OPENEDR_SPKI_PINS=[\"$primary\",\"$reserve\"]"
      # Hermetic: production would download from the SEGARK distribution server; the e2e uploads its releases.
      echo "OPENEDR_AGENT_RELEASE_INDEX_URL=off"
      echo "OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL=off"
      docker run --rm --network none "openedr/backend:$TAG" python -m openedr.cli gen-secrets
      # The full output (with the "KEEP OFFLINE" reserve seeds) stays in the 0700 work dir so the
      # test can rotate keys; in production those seeds live offline.
      docker run --rm --network none "openedr/signer:$TAG" gen-keys | tee "$WORK/signer-keys.offline" |
        grep -E '^OPENEDR_SIGNER_[A-Z_]+=' || true
      # Test-only trust (docs-screenshots): the public keys of a throwaway license issuer and release signer.
      [[ -f "$WORK/extra.env" ]] && cat "$WORK/extra.env"
    } > "$WORK/.env"
  fi
  dc up -d --no-build --wait
  dc run --rm --no-deps migrate python -m openedr.cli bootstrap --tenant-slug "${E2E_TENANT_SLUG:-platform}" \
    --tenant-name "${E2E_TENANT_NAME:-Platform operators}" --admin-username "${E2E_ADMIN_USERNAME:-root}" \
    | sed -n 's/^one-time password (change it at first login): //p' > "$WORK/bootstrap.password"
  test -s "$WORK/bootstrap.password" || { echo "bootstrap did not return a password" >&2; exit 1; }
  chmod 600 "$WORK/bootstrap.password"
  echo "stack $PROJECT up: agent port 127.0.0.1:$AGENT_PORT, console https://127.0.0.1:$CONSOLE_PORT"
}

scenario() {
  (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/scenario.py" --work "$WORK" --project "$PROJECT" \
    --console "https://127.0.0.1:$CONSOLE_PORT" --agent-image "$AGENT_IMAGE" --phase "${1:-main}")
}

console_e2e() {
  # The new console against the same stack, as the tenant admin the scenario created (Playwright).
  local state=$WORK/scenario-state.json
  [[ -f $state ]] || { echo "run the scenario first" >&2; return 1; }
  (cd "$ROOT/web" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund >/dev/null; } &&
   E2E_BASE_URL="https://127.0.0.1:$CONSOLE_PORT" \
   E2E_USER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["admin_username"])' "$state")" \
   E2E_PASSWORD="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["admin_password"])' "$state")" \
   E2E_MFA_SECRET="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("admin_mfa_secret") or "")' "$state")" \
   E2E_EXPECT_DATA=1 E2E_WRITE_CASES=1 npx playwright test)
}

live_discover() {  # every library query on the real agent; extra args go to the script (--only, --only-not-passed)
  (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/live_discover_validate.py" --work "$WORK" \
    --project "$PROJECT" --console "https://127.0.0.1:$CONSOLE_PORT" --agent-image "$AGENT_IMAGE" "$@")
}

load() {  # ingest load and service levels (synthetic devices); needs a scenario-state.json (scenario or smoke)
  (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/load.py" --work "$WORK" \
    --console "https://127.0.0.1:$CONSOLE_PORT" --agent "https://127.0.0.1:$AGENT_PORT" \
    --devices "${E2E_LOAD_DEVICES:-40}" --batches "${E2E_LOAD_BATCHES:-15}" --rows "${E2E_LOAD_ROWS:-100}")
}

smoke() {
  (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/smoke.py" --work "$WORK" \
    --console "https://127.0.0.1:$CONSOLE_PORT" --agent "https://127.0.0.1:$AGENT_PORT")
}

counts() {
  # Every table, so a table added later cannot escape the DR comparison (R4-09). ClickHouse views are
  # excluded (their targets are counted); audit_anchor too: the gateway appends one every minute.
  dc exec -T postgres psql -U openedr -d openedr -tA -c \
    "select 'pg.' || table_name, (xpath('/row/n/text()', query_to_xml(format('select count(*) as n from %I', table_name),
       false, true, '')))[1]::text from information_schema.tables
     where table_schema = 'public' and table_type = 'BASE TABLE' and table_name <> 'alembic_version' order by 1"
  local tables table engine final
  tables=$(dc exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" -q \
    "SELECT name, engine FROM system.tables WHERE database = '"'"'openedr'"'"' AND engine NOT LIKE '"'"'%View%'"'"' AND name <> '"'"'audit_anchor'"'"' ORDER BY name FORMAT TSV"' </dev/null)
  while IFS=$'\t' read -r table engine; do
    [[ -n $table ]] || continue
    # FINAL only where the engine collapses rows (Replacing/Summing/Collapsing… MergeTree): a plain MergeTree
    # (schema_migrations) refuses it with ILLEGAL_FINAL.
    final=""
    [[ $engine == *MergeTree && $engine != MergeTree ]] && final=" FINAL"
    printf 'ch.%s|%s\n' "$table" "$(dc exec -T clickhouse sh -c \
      'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" -q "SELECT count() FROM openedr.$0$1"' "$table" "$final" </dev/null)"
  done <<<"$tables"
}

dr() {
  local backup=$WORK/backup
  rm -rf "$backup"
  # Quiesce every writer first (API, gateway, signer and their periodic jobs keep appending audit events): the
  # counts, the anchor and the backup must all see the same instant, or the restore "gains" a row (R4-09).
  local writers
  writers=$(dc config --services | grep -vxE 'postgres|clickhouse' | tr '\n' ' ')
  # shellcheck disable=SC2086 # one service per word
  dc stop $writers >/dev/null
  # The audit chain head before the backup: after the restore it must still be there (anchor).
  anchor=$(dc run --rm --no-deps -T migrate python -m openedr.cli audit-anchor 2>/dev/null | tail -1)
  counts > "$WORK/dr-before.txt"
  (cd "$ROOT/deploy" && ./backup/backup.sh "$backup") >/dev/null
  dc down -v --remove-orphans
  dc up -d --no-build --wait
  (cd "$ROOT/deploy" && ./backup/restore.sh "$backup") >/dev/null
  dc restart signer gateway api >/dev/null
  for _ in $(seq 1 30); do   # until nginx routes the console to the restarted api again
    curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$CONSOLE_PORT/api/health/ready" | grep -q 200 && break
    sleep 1
  done
  counts > "$WORK/dr-after.txt"
  # Every table must come back with exactly its rows, except the audit trail: whatever runs after the restore
  # (services starting, the first periodic jobs) is audited too, so it may only GROW. That nothing before the
  # backup was lost or changed is verify-audit --anchor's job, right below.
  local audit_before audit_after
  audit_before=$(sed -n 's/^pg\.audit_event|//p' "$WORK/dr-before.txt")
  audit_after=$(sed -n 's/^pg\.audit_event|//p' "$WORK/dr-after.txt")
  if diff -u <(grep -v '^pg\.audit_event|' "$WORK/dr-before.txt") <(grep -v '^pg\.audit_event|' "$WORK/dr-after.txt") \
    && (( audit_after >= audit_before )); then
    echo "[PASS] dr: row counts identical after restore (audit_event $audit_before -> $audit_after)"
  else echo "[FAIL] dr: row counts differ (audit_event $audit_before -> $audit_after)"; return 1; fi
  if (( audit_after > audit_before )); then  # visible, never silent: what was audited after the restore
    dc exec -T postgres psql -U openedr -d openedr -tA -c \
      "select id, actor_type, action, target_type from audit_event order by id desc limit $(( audit_after - audit_before ))"
  fi
  dc run --rm --no-deps migrate python -m openedr.cli verify-audit --anchor "$anchor"
  # A tampered backup is refused.
  cp -R "$backup" "$WORK/backup-tampered" && printf 'x' >> "$WORK/backup-tampered/postgres.dump"
  if (cd "$ROOT/deploy" && ./backup/restore.sh "$WORK/backup-tampered") >/dev/null 2>&1; then
    echo "[FAIL] dr: tampered backup was restored"; return 1
  else echo "[PASS] dr: tampered backup refused"; fi
  rm -rf "$WORK/backup-tampered"
  if [[ "${E2E_NO_AGENT:-0}" == 1 ]]; then echo "dr: agent phase skipped (E2E_NO_AGENT=1)"; else scenario after-dr; fi
}

docs_screenshots() {
  local out=${1:?usage: e2e/run.sh docs-screenshots <output dir>}
  mkdir -p "$out" && out=$(cd "$out" && pwd)
  mkdir -p "$WORK" && chmod 700 "$WORK"
  seed() { (cd "$ROOT/backend" && uv run --frozen python "$ROOT/e2e/docs_seed.py" "$@" --work "$WORK"); }
  [[ -f "$WORK/.env" ]] || seed keys
  # One company, named like the examples of the documentation (admin@suaempresa, edr.suaempresa.com.br).
  E2E_MULTI_TENANT=false E2E_TENANT_SLUG=suaempresa E2E_TENANT_NAME="Sua Empresa" E2E_ADMIN_USERNAME=admin \
    E2E_PUBLIC_GATEWAY_URL=https://edr.suaempresa.com.br:9080 up
  # The real output (rendered as an image by the capture script); the first line is the command itself.
  local fmt='table {{.Service}}\t{{.Status}}\t{{.Ports}}'
  { printf '$ docker compose ps --format "%s"\n' "$fmt"; dc ps --format "$fmt"; } > "$WORK/compose-ps.txt"
  seed seed --console "https://127.0.0.1:$CONSOLE_PORT" --agent "https://127.0.0.1:$AGENT_PORT"
  # The stand-in agent answers Live Discover and Live Response while the console is captured (at most 1 h).
  (cd "$ROOT/backend" && exec uv run --frozen python "$ROOT/e2e/docs_seed.py" agent --work "$WORK" \
    --agent "https://127.0.0.1:$AGENT_PORT") &
  DOCS_AGENT_PID=$!
  trap 'kill "${DOCS_AGENT_PID:-}" 2>/dev/null || true' EXIT
  local rc=0
  (cd "$ROOT/web" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund >/dev/null; } &&
   E2E_BASE_URL="https://127.0.0.1:$CONSOLE_PORT" DOCS_STATE="$WORK/docs-state.json" \
   DOCS_COMPOSE_PS="$WORK/compose-ps.txt" node scripts/docs-screenshots.mjs "$out") || rc=$?
  kill "$DOCS_AGENT_PID" 2>/dev/null || true
  echo "docs-screenshots: PNGs in $out; the stack is left running (e2e/run.sh down removes it)"
  return "$rc"
}

# Containers, volumes and networks Compose labelled with this project, plus the agent's own: works without the
# .env (Compose itself cannot interpolate the stack without it).
purge_project() {
  docker rm -f "$PROJECT-agentd" "$PROJECT-sensor-emu" "$PROJECT-sensor-ctl" >/dev/null 2>&1 || true
  local label="label=com.docker.compose.project=$PROJECT" ids
  ids=$(docker ps -aq --filter "$label")
  [[ -z $ids ]] || docker rm -f $ids >/dev/null
  ids=$(docker volume ls -q --filter "$label")
  [[ -z $ids ]] || docker volume rm -f $ids >/dev/null
  ids=$(docker network ls -q --filter "$label")
  [[ -z $ids ]] || docker network rm $ids >/dev/null 2>&1 || true
  docker volume rm -f "$PROJECT-agentd-state" "$PROJECT-agentd-run" >/dev/null 2>&1 || true
}

down() {
  [[ -f "$WORK/.env" ]] && dc down -v --remove-orphans || true
  purge_project
}

case "${1:-all}" in
  up) up ;;
  scenario) scenario ;;
  down) down ;;
  dr) dr ;;
  counts) counts ;;
  console) console_e2e ;;
  smoke) smoke ;;
  load) load ;;
  live-discover) shift; live_discover "$@" ;;
  docs-screenshots) shift; docs_screenshots "$@" ;;
  ci-smoke) E2E_MULTI_TENANT=false up && smoke && console_e2e && E2E_NO_AGENT=1 dr ;;
  all) E2E_MULTI_TENANT=${E2E_MULTI_TENANT:-true} up && scenario && console_e2e && dr ;;  # two tenants: isolation
  *) echo "usage: $0 [up|scenario|smoke|ci-smoke|console|dr|counts|live-discover|docs-screenshots DIR|down]" >&2; exit 2 ;;
esac
