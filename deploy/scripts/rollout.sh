#!/usr/bin/env bash
# Roll out new images by digest: migrate first, then replace services, then require readiness.
# On failure the previous images are restored. Expects BACKEND_IMAGE, NGINX_IMAGE and SIGNER_IMAGE
# (all by digest). Run from deploy/ of the install (its .env and pki/out).
set -euo pipefail
: "${BACKEND_IMAGE:?}" "${NGINX_IMAGE:?}" "${SIGNER_IMAGE:?}"
PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
# Retag exactly the tag Compose runs (`openedr/*:${OPENEDR_VERSION:-dev}` in docker-compose.yml, usually set in
# .env): any other tag leaves Compose on the previous images while the readiness checks still pass.
env_file=${COMPOSE_ENV_FILES:-.env}
env_file=${env_file%%,*}
TAG=${OPENEDR_VERSION:-}
if [[ -z $TAG && -f $env_file ]]; then TAG=$(sed -n 's/^OPENEDR_VERSION=//p' "$env_file" | tail -n 1); fi
TAG=${TAG:-dev}
export OPENEDR_VERSION=$TAG
# Every service that runs the backend image, not only the two with a readiness probe.
SERVICES=(gateway api relay release-sync intel-exporter intel-feed nginx)
dc() { docker compose -p "$PROJECT" "$@"; }
declare -A previous
for svc in gateway nginx signer; do previous[$svc]=$(dc images -q "$svc" 2>/dev/null | head -1 || true); done
docker pull -q "$BACKEND_IMAGE" && docker pull -q "$NGINX_IMAGE" && docker pull -q "$SIGNER_IMAGE"
docker tag "$BACKEND_IMAGE" "openedr/backend:$TAG"
docker tag "$NGINX_IMAGE" "openedr/nginx:$TAG"
docker tag "$SIGNER_IMAGE" "openedr/signer:$TAG"
# Compose reads the signer image from SIGNER_IMAGE: point it at the local tag so a rollback re-tag applies.
export SIGNER_IMAGE="openedr/signer:$TAG"
rollback() {
  echo "rollout failed; restoring previous images" >&2
  [[ -n "${previous[gateway]}" ]] && docker tag "${previous[gateway]}" "openedr/backend:$TAG"
  [[ -n "${previous[nginx]}" ]] && docker tag "${previous[nginx]}" "openedr/nginx:$TAG"
  [[ -n "${previous[signer]}" ]] && docker tag "${previous[signer]}" "openedr/signer:$TAG"
  dc up -d --no-build signer "${SERVICES[@]}"
  exit 1
}
trap rollback ERR
# An older signer refuses manifests with a chunk kind it does not know (docs/COMPATIBILITY.md): stop it before
# migrate recompiles them, and start the new one before the services that hand it work.
dc stop signer
dc run --rm --no-deps migrate
dc up -d --no-build --force-recreate signer
dc up -d --no-build "${SERVICES[@]}"
for _ in $(seq 1 30); do
  if dc exec -T api python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=3)" \
     && dc exec -T gateway python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3)" \
     && dc exec -T signer /usr/local/bin/openedr-signer health; then
    trap - ERR
    echo "rollout healthy ($TAG)"
    exit 0
  fi
  sleep 5
done
false
