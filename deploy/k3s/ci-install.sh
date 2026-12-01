#!/usr/bin/env bash
# Only for disposable GitHub-hosted runners, never for persistent nodes.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
version=v1.36.6+k3s1
case "$(uname -m)" in
  aarch64) binary=k3s-arm64; sums=sha256sum-arm64.txt ;;
  x86_64) binary=k3s; sums=sha256sum-amd64.txt ;;
  *) exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base="https://github.com/k3s-io/k3s/releases/download/$version"
curl --fail --silent --show-error --location --retry 3 "$base/$binary" -o "$work/$binary"
curl --fail --silent --show-error --location --retry 3 "$base/$sums" -o "$work/checksums"
(cd "$work"; awk -v b="$binary" '$2 == b || $2 == "*"b {print}' checksums > selected; test "$(wc -l < selected)" -eq 1; sha256sum -c selected)
sudo install -m 0755 "$work/$binary" /usr/local/bin/k3s
sudo systemd-run --unit=repolens-ci-k3s /usr/local/bin/k3s server \
  --disable traefik --disable servicelb --secrets-encryption \
  --kubelet-arg=pod-max-pids=256 --kubelet-arg=seccomp-default=true --write-kubeconfig-mode=0600
for attempt in $(seq 1 90); do
  if sudo k3s kubectl get --raw=/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
# API readiness is not node registration. Explicitly wait for a node first.
registered=false
for attempt in $(seq 1 90); do
  if [[ -n "$(sudo k3s kubectl get nodes -o name 2>/dev/null)" ]]; then
    registered=true
    break
  fi
  sleep 2
done
if [[ "$registered" != true ]]; then
  echo "K3s node registration deadline exceeded" >&2
  exit 1
fi
sudo k3s kubectl wait --for=condition=Ready node --all --timeout=180s
# K3s creates packaged add-ons asynchronously after the node is Ready.
for name in local-path-provisioner coredns; do
  sudo k3s kubectl -n kube-system wait --for=create "deployment/$name" --timeout=180s
  sudo k3s kubectl -n kube-system rollout status "deployment/$name" --timeout=180s
done
sudo k3s kubectl wait --for=create storageclass/local-path --timeout=180s
sudo k3s secrets-encrypt status
