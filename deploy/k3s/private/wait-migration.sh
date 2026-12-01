#!/usr/bin/env bash
set -euo pipefail
n() { sudo k3s kubectl -n repolens-private "$@"; }
for i in $(seq 1 90); do
  result=$(n get job repolens-migrate -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}')
  if [[ "$result" == *Complete* ]]; then
    n logs job/repolens-migrate --tail=20
    exit 0
  fi
  if [[ "$result" == *Failed* ]]; then
    n logs job/repolens-migrate --tail=20 || true
    echo "Migration failed; refusing to deploy application." >&2
    exit 1
  fi
  sleep 3
done
n logs job/repolens-migrate --tail=20 || true
echo "Migration deadline exceeded." >&2
exit 1
