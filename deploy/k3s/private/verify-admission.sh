#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
n() { sudo k3s kubectl -n repolens-private "$@"; }
out="${1:-k3s-evidence}"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Test an allowed request and two explicit denials, without creating resources.
n create service clusterip admission-probe --tcp=8080:8080 --dry-run=server -o json > /dev/null
for spec in externalIPs publishNotReadyAddresses; do
  if [[ "$spec" == externalIPs ]]; then
    payload='{"spec":{"externalIPs":["192.0.2.10"]}}'
    expected='RepoLens private services may not specify external IP addresses.'
  else
    payload='{"spec":{"publishNotReadyAddresses":true}}'
    expected='RepoLens private services may not publish unready addresses.'
  fi
  if n patch service postgres --type merge --patch "$payload" --dry-run=server >"$work/rejection" 2>&1; then
    echo "Admission policy unexpectedly allowed $spec" >&2
    exit 1
  fi
  grep -F "$expected" "$work/rejection" >/dev/null
done
printf '%s\n' '{"cluster_ip_allowed":true,"external_ips_denied":true,"publish_unready_denied":true,"dry_run_only":true}' > "$out/admission-controls.json"
