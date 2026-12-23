#!/usr/bin/env bash
# Renova os relógios das ordens de demonstração que vencem sozinhas (plano e autorização valem 15 min; a ação
# entregue a um host offline expira em 15 min): volta a ter uma ordem "aguardando autorização", uma "autorizada"
# e uma "pendente" (host offline). Só na demo (scripts/demo/up.sh).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
STATE="$HERE/.state"
[ -f "$STATE/demo.env" ] || { echo "demo: não está de pé (scripts/demo/up.sh)" >&2; exit 1; }
# shellcheck disable=SC1091
set -a; . "$STATE/secrets.env"; . "$STATE/demo.env"; set +a
cd "$ROOT/backend"
OPENEDR_DATABASE_URL="$OPENEDR_DEMO_OWNER_URL" OPENEDR_CLICKHOUSE_USER=openedr OPENEDR_CLICKHOUSE_PASSWORD="$CLICKHOUSE_PASSWORD" \
  .venv/bin/python "$HERE/seed.py" refresh --state "$STATE"
