#!/bin/sh
# Pull the newest image (published only after every test and security check passed), restart the app if it
# changed, and roll back to the previous image if the new one does not become healthy.
# Run by osint-vault-update.timer every 5 minutes; safe to run by hand.  SKIP_PULL=1: no pull (CI test).
set -eu
cd "$(dirname "$0")"
IMG=$(docker compose config --images app)
old=$(docker image inspect -f '{{.Id}}' "$IMG" 2>/dev/null || true)
[ "${SKIP_PULL:-0}" = 1 ] || docker compose pull -q app
new=$(docker image inspect -f '{{.Id}}' "$IMG")
running=$(docker inspect -f '{{.Image}}' "$(docker compose ps -q app 2>/dev/null)" 2>/dev/null || true)
[ "$running" = "$new" ] && exit 0
[ -n "$running" ] && old=$running
docker compose up -d app
i=0
while [ $i -lt 40 ]; do
  s=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q app)" 2>/dev/null || echo starting)
  if [ "$s" = healthy ]; then
    echo "OSINT Vault updated: $new"
    docker image prune -f >/dev/null
    exit 0
  fi
  [ "$s" = unhealthy ] && break
  i=$((i + 1)); sleep 3
done
echo "The new version did not start properly ($s)." >&2
if [ -n "$old" ] && [ "$old" != "$new" ]; then
  echo "Rolling back to the previous version: $old" >&2
  docker tag "$old" "$IMG"
  docker compose up -d app
fi
exit 1
