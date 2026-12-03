#!/usr/bin/env bash
# Run only on the new, dedicated Linux staging VM after administrator review.
set -euo pipefail
[[ "$(uname -m)" == aarch64 ]]
[[ "$(id -u)" == 0 ]]
if [[ -e /etc/rancher/k3s/config.yaml || -e /etc/systemd/system/k3s.service ]]; then
  echo "Existing cluster detected; refusing to replace it." >&2
  exit 2
fi
if [[ ! -r /proc/swaps || "$(wc -l < /proc/swaps)" -ne 1 ]]; then
  echo "Worker isolation requires a dedicated node with host swap disabled." >&2
  exit 2
fi
version=v1.36.6+k3s1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base="https://github.com/k3s-io/k3s/releases/download/$version"
curl --fail --silent --show-error --location "$base/k3s-arm64" -o "$work/k3s-arm64"
curl --fail --silent --show-error --location "$base/sha256sum-arm64.txt" -o "$work/checksums"
(cd "$work"; awk '$2 == "k3s-arm64" || $2 == "*k3s-arm64" {print}' checksums > selected; test "$(wc -l < selected)" -eq 1; sha256sum -c selected)
install -d -m 0700 /etc/rancher/k3s
install -m 0600 "$(dirname "$0")/config.yaml" /etc/rancher/k3s/config.yaml
install -m 0755 "$work/k3s-arm64" /usr/local/bin/k3s
# Official installer from the same reviewed version; binary already verified.
curl --fail --silent --show-error --location "https://raw.githubusercontent.com/k3s-io/k3s/$version/install.sh" -o "$work/install.sh"
INSTALL_K3S_SKIP_DOWNLOAD=true INSTALL_K3S_EXEC=server sh "$work/install.sh"
k3s kubectl wait --for=condition=Ready node --all --timeout=240s
