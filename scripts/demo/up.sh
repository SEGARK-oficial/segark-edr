#!/usr/bin/env bash
# Demonstração local da console com dados FICTÍCIOS (governança de IA, PR #198). Ferramenta de desenvolvimento:
# não entra no build nem no deploy. Sobe PostgreSQL e ClickHouse descartáveis (tmpfs), aplica as migrações, cria o
# tenant e os usuários de demo, sobe a API, o gateway dos agentes e o console (vite), semeia a frota fictícia e,
# por padrão, o agente simulado. `scripts/demo/down.sh` derruba tudo.
#
#   scripts/demo/up.sh               # tudo, com o agente simulado
#   scripts/demo/up.sh --sem-agente  # sem o agente simulado (as ações ficam paradas na fila, como sem signer)
#
# Portas (fixas, sobrescrevíveis): DEMO_PG_PORT, DEMO_CH_PORT, DEMO_API_PORT, DEMO_GW_PORT, DEMO_WEB_PORT.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
STATE="$HERE/.state"
PY="$ROOT/backend/.venv/bin/python"
PG_PORT="${DEMO_PG_PORT:-56632}"
CH_PORT="${DEMO_CH_PORT:-59323}"
API_PORT="${DEMO_API_PORT:-18080}"
GW_PORT="${DEMO_GW_PORT:-18081}"
WEB_PORT="${DEMO_WEB_PORT:-5180}"
PG_NAME="${DEMO_NAME:-openedr-demo}-pg"
CH_NAME="${DEMO_NAME:-openedr-demo}-ch"
# As mesmas imagens do serviço de teste do CI (.github/workflows/ci.yml, job backend).
PG_IMAGE="postgres:15-alpine@sha256:f7d23353e1b15400d22ebe31189f4d314b87a4c129cc400c8c2d8d4ca127bf81"
CH_IMAGE="clickhouse/clickhouse-server:24.3-alpine@sha256:c3f166f4a80098480463d897a63f6867d24e3a7661fc1fe72e889788115a25f1"
WITH_AGENT=1

for arg in "$@"; do
  case "$arg" in
    --sem-agente) WITH_AGENT=0 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "argumento desconhecido: $arg" >&2; exit 2 ;;
  esac
done

die() { echo "demo: $*" >&2; exit 1; }
[ -x "$PY" ] || die "falta backend/.venv (cd backend && uv sync)"
[ -d "$ROOT/web/node_modules" ] || die "falta web/node_modules (cd web && npm ci)"
command -v docker >/dev/null || die "docker não encontrado"
if [ -e "$STATE/pids" ] || docker ps -a --format '{{.Names}}' | grep -qx "$PG_NAME"; then
  die "a demo já está de pé (ou sobrou de antes): rode scripts/demo/down.sh primeiro"
fi
for port in "$PG_PORT" "$CH_PORT" "$API_PORT" "$GW_PORT" "$WEB_PORT"; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    die "a porta $port está ocupada (outro projeto?); escolha outra pela variável DEMO_*_PORT"
  fi
done

mkdir -p "$STATE"
chmod 700 "$STATE"
: > "$STATE/pids"

# ----------------------------------------------------------------------------- segredos gerados na hora
# `openedr gen-secrets` (o mesmo do deploy) e, à parte, o par da licença de demo (só a pública vai ao ambiente).
(cd "$ROOT/backend" && "$PY" -m openedr.cli gen-secrets) > "$STATE/secrets.env"
"$PY" "$HERE/seed.py" keys --state "$STATE"
# shellcheck disable=SC1091
set -a; . "$STATE/secrets.env"; set +a
DB=openedr_demo
OWNER_URL="postgresql+psycopg://openedr:${POSTGRES_PASSWORD}@127.0.0.1:${PG_PORT}/${DB}"
APP_URL="postgresql+psycopg://openedr_app:${OPENEDR_APP_DB_PASSWORD}@127.0.0.1:${PG_PORT}/${DB}"
{
  echo "OPENEDR_DEMO=1"
  echo "OPENEDR_ENVIRONMENT=development"
  echo "OPENEDR_CLICKHOUSE_URL=http://127.0.0.1:${CH_PORT}"
  echo "OPENEDR_CLICKHOUSE_DATABASE=${DB}"
  echo "OPENEDR_DEMO_OWNER_URL=${OWNER_URL}"
  echo "OPENEDR_DEMO_APP_URL=${APP_URL}"
  echo "OPENEDR_DEMO_API=http://127.0.0.1:${API_PORT}"
  echo "OPENEDR_DEMO_GATEWAY=http://127.0.0.1:${GW_PORT}"
  # O sensor silenciado abriria alerta para o host offline de propósito; fica desligado na demo.
  echo "OPENEDR_SILENCE_JOB_ENABLED=false"
  # Resposta coordenada (3C): a camada de identidade executa no provedor SIMULADO (nunca no real).
  echo "OPENEDR_AI_IDENTITY_RESPONSE_ENABLED=true"
  # Navegador e dados (4A): a extensão relata ao gateway (o report.url dos artefatos de gestão).
  echo "OPENEDR_BROWSER_EVENTS_URL=http://127.0.0.1:${GW_PORT}"
  # A sessão do agente simulado dura a demo inteira (produção: 1 h com renovação).
  echo "OPENEDR_AGENT_SESSION_TTL_S=604800"
  echo "OPENEDR_PACKAGE_DIR=${STATE}/packages"
  echo "OPENEDR_COLLECTED_FILES_DIR=${STATE}/collected"
  echo "OPENEDR_KEYRINGS_DIR=${STATE}/keyrings"
  cat "$STATE/license.env"
} > "$STATE/demo.env"
chmod 600 "$STATE"/*.env
mkdir -p "$STATE/packages" "$STATE/collected" "$STATE/keyrings"
# shellcheck disable=SC1091
set -a; . "$STATE/demo.env"; set +a

# ----------------------------------------------------------------------------- bancos descartáveis (tmpfs)
echo "demo: subindo PostgreSQL ($PG_PORT) e ClickHouse ($CH_PORT)"
docker run -d --name "$PG_NAME" -e POSTGRES_USER=openedr -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
  -e POSTGRES_DB="$DB" -p "127.0.0.1:${PG_PORT}:5432" --tmpfs /var/lib/postgresql/data "$PG_IMAGE" >/dev/null
docker run -d --name "$CH_NAME" -e CLICKHOUSE_USER=openedr -e CLICKHOUSE_PASSWORD="$CLICKHOUSE_PASSWORD" \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -p "127.0.0.1:${CH_PORT}:8123" --tmpfs /var/lib/clickhouse \
  --ulimit nofile=262144:262144 "$CH_IMAGE" >/dev/null
ready=0
for _ in $(seq 1 60); do
  if docker exec "$PG_NAME" pg_isready -U openedr -d "$DB" >/dev/null 2>&1 \
     && curl -fs "http://127.0.0.1:${CH_PORT}/ping" >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[ "$ready" = 1 ] || die "os bancos não ficaram prontos (docker logs $PG_NAME / $CH_NAME)"
sleep 2  # o entrypoint do postgres reinicia o servidor uma vez depois do initdb

# ----------------------------------------------------------------------------- migrações, tenant e papéis
owner() { OPENEDR_DATABASE_URL="$OWNER_URL" OPENEDR_CLICKHOUSE_USER=openedr OPENEDR_CLICKHOUSE_PASSWORD="$CLICKHOUSE_PASSWORD" "$@"; }
echo "demo: migrações (PostgreSQL e data lake)"
(cd "$ROOT/backend" && owner "$PY" -m openedr.cli migrate) > "$STATE/migrate.log" 2>&1 || { cat "$STATE/migrate.log" >&2; die "migrate falhou"; }
(cd "$ROOT/backend" && owner env -u OPENEDR_CH_READER_PASSWORD "$PY" -m openedr.cli bootstrap --tenant-slug demo-ficticia \
  --tenant-name "Empresa Fictícia (demo)" --admin-username admin) > "$STATE/bootstrap.log" 2>&1 \
  || { cat "$STATE/bootstrap.log" >&2; die "bootstrap falhou"; }
(cd "$ROOT/backend" && owner "$PY" -m openedr.cli provision-roles) >> "$STATE/migrate.log" 2>&1 \
  || { cat "$STATE/migrate.log" >&2; die "provision-roles falhou"; }
# Usuários de demo (senhas de demo, sem troca de senha nem MFA: só neste tenant descartável) e a licença de demo.
(cd "$ROOT/backend" && owner "$PY" "$HERE/seed.py" users --state "$STATE")

# ----------------------------------------------------------------------------- assinador (opcional)
# O binário real do assinador (signer/, `cargo build`), quando existe: assina os manifestos de política (a política
# v2 de controle de aplicativos chega assinada aos hosts) e as ações. Chaves de demo geradas na hora, papel próprio
# dentro de openedr_signer, chaveiros exportados para a API e o gateway. Sem o binário, a demo segue como antes
# (manifestos "aguardando o assinador").
SIGNER_BIN="${DEMO_SIGNER_BIN:-$ROOT/signer/target/debug/openedr-signer}"
if [ -x "$SIGNER_BIN" ]; then
  echo "demo: assinador $SIGNER_BIN"
  SIGNER_PW="$("$PY" -c 'import secrets; print(secrets.token_hex(24))')"
  docker exec "$PG_NAME" psql -q -U openedr -d "$DB" \
    -c "CREATE ROLE demo_signer LOGIN PASSWORD '${SIGNER_PW}' IN ROLE openedr_signer" >/dev/null
  "$PY" - "$STATE/signer.env" "postgres://demo_signer:${SIGNER_PW}@127.0.0.1:${PG_PORT}/${DB}" <<'PYEOF'
import os, sys
out, url = sys.argv[1], sys.argv[2]
lines = [f"OPENEDR_SIGNER_DATABASE_URL={url}", "OPENEDR_SIGNER_POLL_S=2"]
for p in ("ACTION", "POLICY", "UPDATE"):
    lines += [f"OPENEDR_SIGNER_{p}_KEY={os.urandom(32).hex()}", f"OPENEDR_SIGNER_{p}_KEY_ID={p.lower()}-demo"]
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, ("\n".join(lines) + "\n").encode())
os.close(fd)
PYEOF
  (set -a; . "$STATE/signer.env"; set +a; "$SIGNER_BIN" export-keyrings --out "$STATE/keyrings") > "$STATE/signer-keyrings.log" 2>&1 \
    || { cat "$STATE/signer-keyrings.log" >&2; die "export-keyrings falhou"; }
fi

# ----------------------------------------------------------------------------- API, gateway e console
# Como em produção: PostgreSQL pelo papel da aplicação, ClickHouse pelos usuários de menor privilégio.
start() {  # start <nome> <comando...>: em segundo plano, log em .state/<nome>.log, pid em .state/pids
  local name="$1"; shift
  "$@" > "$STATE/$name.log" 2>&1 &
  echo "$! $name" >> "$STATE/pids"
}
cd "$ROOT/backend"
OPENEDR_DATABASE_URL="$APP_URL" OPENEDR_CLICKHOUSE_USER="${DB}_reader" OPENEDR_CLICKHOUSE_PASSWORD="$OPENEDR_CH_READER_PASSWORD" \
  start api "$PY" -m uvicorn openedr.api.app:app --host 127.0.0.1 --port "$API_PORT" --no-server-header
OPENEDR_DATABASE_URL="$APP_URL" OPENEDR_CLICKHOUSE_USER="${DB}_ingest" OPENEDR_CLICKHOUSE_PASSWORD="$OPENEDR_CH_INGEST_PASSWORD" \
  start gateway "$PY" -m uvicorn openedr.gateway.app:app --host 127.0.0.1 --port "$GW_PORT" --no-server-header
if [ -x "$SIGNER_BIN" ]; then
  start signer bash -c 'set -a; . "$1"; set +a; exec "$2" run' _ "$STATE/signer.env" "$SIGNER_BIN"
fi
cd "$ROOT/web"
OPENEDR_API_URL="http://127.0.0.1:${API_PORT}" start web ./node_modules/.bin/vite --host 127.0.0.1 --port "$WEB_PORT" --strictPort
cd "$ROOT"
up=0
for _ in $(seq 1 60); do
  if curl -fs "http://127.0.0.1:${API_PORT}/api/health/live" >/dev/null 2>&1 \
     && curl -fs "http://127.0.0.1:${GW_PORT}/health/live" >/dev/null 2>&1 \
     && curl -fs "http://127.0.0.1:${WEB_PORT}/" >/dev/null 2>&1; then
    up=1; break
  fi
  sleep 1
done
[ "$up" = 1 ] || die "API, gateway ou console não subiram (veja $STATE/api.log, gateway.log, web.log)"

# ----------------------------------------------------------------------------- frota fictícia
echo "demo: semeando a frota fictícia"
(cd "$ROOT/backend" && owner "$PY" "$HERE/seed.py" seed --state "$STATE")
if [ "$WITH_AGENT" = 1 ]; then
  cd "$ROOT/backend"
  owner start fake_agent "$PY" "$HERE/fake_agent.py" --state "$STATE"
  cd "$ROOT"
fi

cat <<EOF

Demo de pé (dados FICTÍCIOS).
  Console:  http://127.0.0.1:${WEB_PORT}/   (governança de IA: http://127.0.0.1:${WEB_PORT}/ai)
  API:      http://127.0.0.1:${API_PORT}    gateway dos agentes: http://127.0.0.1:${GW_PORT}
  Agente simulado: $([ "$WITH_AGENT" = 1 ] && echo "ligado (log: $STATE/fake_agent.log)" || echo "desligado")
  Assinador: $([ -x "$SIGNER_BIN" ] && echo "ligado (log: $STATE/signer.log)" || echo "desligado (sem $SIGNER_BIN)")
  Logs e estado: $STATE

Usuários de demo (senhas de demo, só deste ambiente):
$(cat "$STATE/logins.txt")

Dar mais 15 min às ordens "aguardando autorização", "autorizada" e "pendente":
  scripts/demo/refresh.sh
Derrubar tudo:
  scripts/demo/down.sh
EOF
