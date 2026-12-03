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
      command:
        - python
        - -I
        - -B
        - -c
        - |
          import json
          from pathlib import Path
          root = Path('/scan-input/repository')
          root.mkdir()
          (root / 'fixture').write_bytes(b'synthetic')
          Path('/scan-input/probe-binary').write_bytes(b'synthetic executable marker')
          Path('/scan-input/probe-config').write_bytes(b'synthetic rules marker')
          binding = {'tenant': '11111111-1111-4111-8111-111111111111',
                     'job': '22222222-2222-4222-8222-222222222222',
                     'repository': 'https://github.com/example/synthetic.git', 'commit': 'a' * 40}
          Path('/scan-input/ready.json').write_text(json.dumps({'identity': binding,
              'run_id': '33333333-3333-4333-8333-333333333333',
              'snapshot_sha256': 'b' * 64, 'coverage': 'REGULAR_BLOBS_ONLY'}))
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
          import asyncio, errno, hashlib, json, os, socket
          from pathlib import Path
          from types import SimpleNamespace
          from unittest.mock import AsyncMock, Mock, patch
          from app.execution import staging_workers
          source = Path('/scan-input/repository/fixture')
          assert staging_workers._mounted_read_only(source) and source.read_bytes() == b'synthetic'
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
          marker = json.loads(Path('/scan-input/ready.json').read_text())
          args = SimpleNamespace(**marker['identity'], run_id=marker['run_id'], digest='c' * 64, scanner='semgrep',
              binary_sha256=hashlib.sha256(b'synthetic executable marker').hexdigest(),
              config_sha256=hashlib.sha256(b'synthetic rules marker').hexdigest())
          result = Mock()
          result.model_dump.return_value = {'findings': []}
          adapter = SimpleNamespace(scan=AsyncMock(return_value=result),
              tool_path='/scan-input/probe-binary', config_path='/scan-input/probe-config')
          with patch.object(staging_workers, 'OfflineSemgrep', return_value=adapter) as constructor:
              try:
                  asyncio.run(staging_workers.scan(args))
              except RuntimeError as exc:
                  assert str(exc) == 'Prepared scanner binding does not match'
              else:
                  raise RuntimeError('Scanner admitted a mismatched digest')
              constructor.assert_not_called()
              args.digest = marker['snapshot_sha256']
              try:
                  asyncio.run(staging_workers.scan(SimpleNamespace(**{**vars(args), 'binary_sha256': 'd' * 64})))
              except RuntimeError as exc:
                  assert str(exc) == 'Scanner binary digest does not match'
              else:
                  raise RuntimeError('Scanner admitted a mismatched binary')
              adapter.scan.assert_not_awaited()
              constructor.reset_mock()
              admitted = asyncio.run(staging_workers.scan(args))
              constructor.assert_called_once()
              adapter.scan.assert_awaited_once_with(str(source.parent))
              assert admitted['snapshot_sha256'] == args.digest
              assert admitted['scanner_artifacts'] == {'binary_sha256': args.binary_sha256,
                  'config_sha256': args.config_sha256}
          print(json.dumps({'mount_read_only': True, 'source_write_errno': errno.EROFS,
                            'scratch_writable': True, 'service_token_absent': True,
                            'credential_environment_absent': True, 'database_canary_denied': True,
                            'mismatched_digest_rejected_before_adapter': True,
                            'mismatched_binary_rejected_before_execution': True,
                            'read_only_scanner_asset_digests_verified': True,
                            'matched_digest_admitted_to_mock_adapter': True,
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
