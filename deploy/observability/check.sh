#!/usr/bin/env bash
# Validate the observability configuration with the pinned images (no network, read-only):
#   promtool check config, promtool check rules, promtool test rules (prometheus/tests),
#   amtool check-config on both renderings of alertmanager.yml (with and without a webhook),
#   and that every Grafana dashboard is valid JSON.
# usage: deploy/observability/check.sh     (needs docker; from any directory)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
image() { sed -n "s|^ *image: \($1:[^ ]*\) *$|\1|p" "$HERE/compose.observability.yml" | head -n 1; }
PROM=$(image prom/prometheus)
AM=$(image prom/alertmanager)
[[ -n $PROM && -n $AM ]] || { echo "cannot read the pinned images from compose.observability.yml" >&2; exit 1; }
run() { docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true "$@"; }
P="$HERE/prometheus"

echo "== promtool check config ($PROM)"
run -v "$P:/etc/prometheus:ro" --entrypoint /bin/promtool "$PROM" check config /etc/prometheus/prometheus.yml
echo "== promtool check rules"
run -v "$P:/etc/prometheus:ro" --entrypoint /bin/sh "$PROM" -c 'promtool check rules /etc/prometheus/rules/*.yml'
echo "== promtool test rules"
run -v "$P:/etc/prometheus:ro" --entrypoint /bin/sh "$PROM" -c 'promtool test rules /etc/prometheus/tests/*.yml'

echo "== amtool check-config ($AM)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed '/# OPENEDR_WEBHOOK$/d' "$HERE/alertmanager/alertmanager.yml" > "$tmp/alertmanager-null.yml"
cp "$HERE/alertmanager/alertmanager.yml" "$tmp/alertmanager-webhook.yml"
chmod 644 "$tmp"/*.yml
chmod 755 "$tmp"
run -v "$tmp:/cfg:ro" --entrypoint /bin/amtool "$AM" check-config /cfg/alertmanager-null.yml /cfg/alertmanager-webhook.yml

echo "== grafana dashboards"
for f in "$HERE"/grafana/dashboards/*.json; do
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["uid"] and d["panels"]; print("  ok", sys.argv[1].rsplit("/",1)[-1], len(d["panels"]), "panels")' "$f"
done
echo "all observability checks passed"
