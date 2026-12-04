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

# Install only on the disposable runner. Pin the exact archive as well as its
# release tag so runtime artifacts cannot silently change between trials.
runsc_release=20261123.1
case "$(uname -m)" in
  aarch64) runsc_sha=0088b9c58959f58118c27375a1941db31fd9f3c62e484c4ed2094f25dda693bf ;;
  x86_64) runsc_sha=95c23cd8eda66eab351717e5ee2b1a5703f848bb73ac855a7b281e1c6cd178e8 ;;
esac
archive="gvisor-$(uname -m).tar.bz2"
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/google/gvisor/releases/download/release-$runsc_release/$archive" -o "$work/$archive"
(cd "$work"; printf '%s  %s\n' "$runsc_sha" "$archive" | sha256sum -c -)
# This release's runtime helpers must remain next to runsc.
sudo tar -xjf "$work/$archive" --no-same-owner -C /usr/local/bin runsc containerd-shim-runsc-v1 gvisor-bin
sudo install -d -m 0755 /var/lib/rancher/k3s/agent/etc/containerd
sudo tee /var/lib/rancher/k3s/agent/etc/containerd/runsc.toml > /dev/null <<'TOML'
[runsc_config]
  systemd-cgroup = "true"
TOML
sudo tee /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl > /dev/null <<'TOML'
{{ template "base" . }}
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.'runsc']
  runtime_type = "io.containerd.runsc.v1"
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.'runsc'.options]
    TypeUrl = "io.containerd.runsc.v1.options"
    ConfigPath = "/var/lib/rancher/k3s/agent/etc/containerd/runsc.toml"
TOML

# The runsc sandbox may use host swap even when Kubernetes requests NoSwap.
# Enforce this on the disposable node before starting any worker.
sudo swapoff --all
[[ "$(wc -l < /proc/swaps)" -eq 1 ]]
sudo systemd-run --unit=repolens-ci-k3s /usr/local/bin/k3s server \
  --disable traefik --disable servicelb --secrets-encryption \
  --kubelet-arg=fail-swap-on=true --kubelet-arg=pod-max-pids=256 \
  --kubelet-arg=seccomp-default=true --write-kubeconfig-mode=0600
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
sudo k3s kubectl label node --all repolens.io/isolation=staging
# K3s creates packaged add-ons asynchronously after the node is Ready.
for name in local-path-provisioner coredns; do
  sudo k3s kubectl -n kube-system wait --for=create "deployment/$name" --timeout=180s
  sudo k3s kubectl -n kube-system rollout status "deployment/$name" --timeout=180s
done
sudo k3s kubectl wait --for=create storageclass/local-path --timeout=180s
sudo k3s secrets-encrypt status
