#!/usr/bin/env bash
# Synthetic controls on the disposable hosted runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
out="${1:-k3s-evidence}"
mkdir -p "$out"
k() { sudo k3s kubectl "$@"; }

# Two mounts in a private mount namespace. These exercise kernel limits
# directly and do not rely on emptyDir, Kubernetes eviction or a CSI claim.
work=$(mktemp -d)
mkdir "$work/bytes" "$work/inodes"
trap 'rmdir "$work/bytes" "$work/inodes" "$work"' EXIT
sudo unshare --mount --propagation private bash -s -- "$work" > "$out/worker-kernel-quota.json" <<'SH'
set -euo pipefail
mount -t tmpfs -o size=1m,nr_inodes=1024,nosuid,nodev,noexec tmpfs "$1/bytes"
mount -t tmpfs -o size=1m,nr_inodes=64,nosuid,nodev,noexec tmpfs "$1/inodes"
python3 - "$1" <<'PY'
import errno, json, os, sys
from pathlib import Path

base = Path(sys.argv[1])
byte_volume, inode_volume = base / "bytes", base / "inodes"
quota = 1024 * 1024
byte_stats = os.statvfs(byte_volume)
inode_stats = os.statvfs(inode_volume)
assert byte_stats.f_blocks * byte_stats.f_frsize == quota
assert inode_stats.f_files == 64
with (byte_volume / "quota-marker").open("xb", buffering=0) as stream:
    assert stream.write(b"x" * (quota // 2)) == quota // 2
    remainder = stream.write(b"x" * quota)
    assert 0 < remainder <= quota // 2
    try:
        stream.write(b"x")
    except OSError as exc:
        assert exc.errno == errno.ENOSPC
    else:
        raise RuntimeError("Byte quota failed to enforce its limit")
assert (byte_volume / "quota-marker").stat().st_size == quota
assert not (inode_volume / "quota-marker").exists()
for number in range(64):
    try:
        (inode_volume / str(number)).touch(exist_ok=False)
    except OSError as exc:
        assert exc.errno == errno.ENOSPC and 0 < number < 64
        assert os.statvfs(inode_volume).f_bavail > 0
        break
else:
    raise RuntimeError("Inode quota failed to enforce its limit")
print(json.dumps({"tmpfs_limit_bytes": quota, "tmpfs_limit_inodes": 64,
                  "hard_byte_limit_enforced": True, "hard_inode_limit_enforced": True,
                  "production_certification": False}))
PY
SH
test ! -e "$work/bytes/quota-marker"

# Reuse the staged worker namespace and its actual default-deny policy.
k apply -f deploy/kubernetes/staging/namespace.yaml
k apply -f deploy/kubernetes/staging/isolation.yaml
backend=$(k -n repolens-private get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')
db_ip=$(k -n repolens-private get pod postgres-0 -o jsonpath='{.status.podIP}')
positive() {
  k -n repolens-private exec "$backend" -- python -c \
    'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=5).close()' "$db_ip"
}
positive
k -n repolens-workers create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: scanner-source-boundary-probe
spec:
  serviceAccountName: repolens-worker
  automountServiceAccountToken: false
  enableServiceLinks: false
  runtimeClassName: repolens-sandbox
  restartPolicy: Never
  activeDeadlineSeconds: 90
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile: {type: RuntimeDefault}
  initContainers:
    - name: prepare-source
      image: repolens-backend:local
      imagePullPolicy: Never
      command: ["python", "-I", "-B", "-c", "from pathlib import Path; Path('/scan-input/fixture').write_bytes(b'synthetic')"]
      securityContext: &restricted
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources: &bounds
        requests: {cpu: 100m, memory: 128Mi, ephemeral-storage: 32Mi}
        limits: {cpu: 500m, memory: 256Mi, ephemeral-storage: 64Mi}
      volumeMounts: [{name: input, mountPath: /scan-input}]
  containers:
    - name: scanner
      image: repolens-backend:local
      imagePullPolicy: Never
      command:
        - python
        - -I
        - -B
        - -c
        - |
          import errno, json, os, socket
          from pathlib import Path
          from app.execution.staging_workers import _mounted_read_only
          source = Path('/scan-input/fixture')
          assert _mounted_read_only(source) and source.read_bytes() == b'synthetic'
          try:
              source.write_bytes(b'changed')
          except OSError as exc:
              assert exc.errno == errno.EROFS
          else:
              raise RuntimeError('Scanner mount allowed a source write')
          assert not Path('/var/run/secrets/kubernetes.io/serviceaccount/token').exists()
          assert not {'DATABASE_URL', 'GITHUB_APP_PRIVATE_KEY', 'OPENAI_API_KEY'} & os.environ.keys()
          Path('/scratch/fixture').write_bytes(b'private scratch')
          try:
              socket.create_connection(("$db_ip", 5432), timeout=3).close()
          except OSError:
              pass
          else:
              raise RuntimeError('Worker reached the private canary')
          print(json.dumps({'mount_read_only': True, 'source_write_errno': errno.EROFS,
                            'scratch_writable': True, 'service_token_absent': True,
                            'credential_environment_absent': True, 'database_canary_denied': True,
                            'production_certification': False}))
      securityContext: *restricted
      resources: *bounds
      volumeMounts:
        - {name: input, mountPath: /scan-input, readOnly: true}
        - {name: scratch, mountPath: /scratch}
  volumes:
    - {name: input, emptyDir: {medium: Memory, sizeLimit: 32Mi}}
    - {name: scratch, emptyDir: {medium: Memory, sizeLimit: 32Mi}}
YAML
if ! k -n repolens-workers wait --for=jsonpath='{.status.phase}'=Succeeded pod/scanner-source-boundary-probe --timeout=90s; then
  k -n repolens-workers get pod scanner-source-boundary-probe -o wide
  k -n repolens-workers logs scanner-source-boundary-probe --all-containers=true --tail=20 || true
  exit 1
fi
positive
k -n repolens-workers logs scanner-source-boundary-probe -c scanner > "$out/worker-source-boundary.json"
python3 -m json.tool "$out/worker-source-boundary.json" > /dev/null
pod_id=$(sudo k3s crictl pods --name scanner-source-boundary-probe -q)
[[ "$pod_id" =~ ^[a-f0-9]{64}$ ]]
runtime=$(sudo k3s ctr -n k8s.io containers info "$pod_id" | jq -r '.Runtime.Name')
[[ "$runtime" == io.containerd.runsc.v1 ]]
runsc --version > "$out/worker-runtime-version.txt"
jq -n --arg runtime "$runtime" '{containerd_runtime: $runtime, production_certification: false}' \
  > "$out/worker-runtime.json"
