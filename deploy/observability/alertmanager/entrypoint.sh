#!/bin/sh
# Entrypoint of the alertmanager service (observability overlay): renders the configuration from
# /etc/alertmanager/alertmanager.yml (read-only) into the container's tmpfs, then runs Alertmanager.
# The webhook URL (it may embed a token) goes to a 0600 file read through `url_file`, never into
# the rendered configuration, the command line or the logs.
set -eu
umask 077
RUN=/tmp/alertmanager
mkdir -p "$RUN"
if [ -n "${OPENEDR_ALERT_WEBHOOK_URL:-}" ]; then
  case "$OPENEDR_ALERT_WEBHOOK_URL" in
    https://* | http://*) ;;
    *) echo "OPENEDR_ALERT_WEBHOOK_URL must start with https:// (or http:// inside a trusted network)" >&2; exit 2 ;;
  esac
  printf '%s' "$OPENEDR_ALERT_WEBHOOK_URL" > "$RUN/webhook-url"
  cp /etc/alertmanager/alertmanager.yml "$RUN/alertmanager.yml"
  echo "alertmanager: notifications go to the webhook configured in OPENEDR_ALERT_WEBHOOK_URL"
else
  sed '/# OPENEDR_WEBHOOK$/d' /etc/alertmanager/alertmanager.yml > "$RUN/alertmanager.yml"
  echo "alertmanager: OPENEDR_ALERT_WEBHOOK_URL is empty: null receiver, alerts stay in Alertmanager" >&2
fi
unset OPENEDR_ALERT_WEBHOOK_URL
# --cluster.listen-address= : a single instance, no gossip port.
exec /bin/alertmanager --config.file="$RUN/alertmanager.yml" --storage.path=/alertmanager \
  --web.listen-address=:9093 --cluster.listen-address= "$@"
