#!/usr/bin/env bash
# Derruba a demo local (scripts/demo/up.sh): os processos que ela subiu (API, gateway, console, agente simulado),
# os contêineres openedr-demo-pg e openedr-demo-ch (dados em tmpfs: somem junto) e o estado em .state.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="$HERE/.state"

if [ -f "$STATE/pids" ]; then
  while read -r pid name; do
    [ -n "${pid:-}" ] || continue
    if kill -0 "$pid" 2>/dev/null; then
      # o processo e os filhos dele (o vite sobe um esbuild)
      pkill -TERM -P "$pid" 2>/dev/null || true
      kill -TERM "$pid" 2>/dev/null || true
      echo "demo: parado $name ($pid)"
    fi
  done < "$STATE/pids"
  sleep 2
  while read -r pid _; do
    [ -n "${pid:-}" ] || continue
    pkill -KILL -P "$pid" 2>/dev/null || true
    kill -KILL "$pid" 2>/dev/null || true
  done < "$STATE/pids"
fi
for name in "${DEMO_NAME:-openedr-demo}-pg" "${DEMO_NAME:-openedr-demo}-ch"; do
  if docker rm -f "$name" >/dev/null 2>&1; then echo "demo: removido o contêiner $name"; fi
done
rm -rf "$STATE"
echo "demo: tudo derrubado"
