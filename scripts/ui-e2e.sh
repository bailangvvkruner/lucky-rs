#!/bin/bash
# Ensure a persistent host-network headless Chromium with CDP (default :9222) and run browser UI e2e tests.
# The container is named lucky-browser and persists across runs; CDP is reachable at http://127.0.0.1:9222/json.
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}"
CDP_PORT="${CDP_PORT:-9222}"
export CDP_PORT
CONTAINER="${LUCKY_BROWSER_CONTAINER:-lucky-browser}"
IMAGE="${LUCKY_BROWSER_IMAGE:-lucky-browser:local}"
CHROME_FLAGS="--headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --remote-debugging-port=${CDP_PORT} --remote-debugging-address=0.0.0.0 --remote-allow-origins=* --user-data-dir=/tmp/crprof --no-first-run --disable-extensions about:blank"

cdp_ready() {
  node -e "fetch('http://127.0.0.1:${CDP_PORT}/json/version').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
}

if ! cdp_ready; then
  RUNNING="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
  if [ "$RUNNING" != "true" ]; then
    if docker inspect "$CONTAINER" >/dev/null 2>&1; then
      docker start "$CONTAINER" >/dev/null
    elif docker image inspect "$IMAGE" >/dev/null 2>&1; then
      docker run -d --name "$CONTAINER" --restart unless-stopped --network host "$IMAGE" $CHROME_FLAGS >/dev/null
    else
      echo "Browser image $IMAGE not found." >&2
      echo "Build it once from debian:12-slim with: apt-get update && apt-get install -y --no-install-recommends xdg-desktop-portal-gtk chromium" >&2
      echo "then: docker commit --change 'CMD [\"chromium\",\"--headless=new\",\"--no-sandbox\",\"--remote-debugging-port=9222\"] <cid> $IMAGE" >&2
      exit 1
    fi
  else
    # Container is a generic sleep container: start chromium inside it.
    docker exec "$CONTAINER" sh -c "pgrep -f 'remote-debugging-port=${CDP_PORT}' >/dev/null 2>&1 || (nohup chromium ${CHROME_FLAGS} >/tmp/chromium.log 2>&1 &)"
  fi
  for _ in $(seq 1 80); do
    cdp_ready && break
    sleep 0.5
  done
fi

if ! cdp_ready; then
  echo "Chromium CDP endpoint not reachable on 127.0.0.1:${CDP_PORT}" >&2
  docker logs --tail 30 "$CONTAINER" >&2 || true
  exit 1
fi

exec node tests/ui-e2e.mjs
