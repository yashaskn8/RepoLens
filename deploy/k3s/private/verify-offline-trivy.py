"""Qualify the pinned real scanner on a disposable offline gVisor Pod."""

import json
import os
from pathlib import Path
from runpy import run_path
import sys
import time
from uuid import uuid4


PREPARE = """
import os, subprocess, sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from app.execution import staging_workers
from app.execution.snapshot_handoff import identity, publish_snapshot

tenant, job, run_id = sys.argv[1:]
repository = 'https://github.com/example/offline-fixture.git'
env = {'PATH': os.environ['PATH'], 'HOME': '/scratch', 'GIT_CONFIG_GLOBAL': os.devnull,
       'GIT_CONFIG_NOSYSTEM': '1'}
with TemporaryDirectory(dir='/scratch') as workspace:
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=workspace, text=True, env=env).strip()
    git('init', '-q', '-b', 'main')
    (Path(workspace) / 'requirements.txt').write_text('urllib3==1.25.2\\n')
    git('add', 'requirements.txt')
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'Initial fixture')
    commit = git('rev-parse', 'HEAD')
    bundle = Path('/scratch/source.zip')
    receipt = publish_snapshot(workspace, identity(tenant, job, repository, commit), bundle)
staging_workers.prepare_scan(SimpleNamespace(tenant=tenant, job=job, run_id=run_id, repository=repository, commit=commit,
                                            bundle=str(bundle), digest=receipt['sha256']))
"""


EXECUTE = """
import errno, hashlib, json, os, sys, time
from pathlib import Path
from app.execution import staging_workers
from app.execution.worker_admission import WorkerRequest
from app.execution.worker_results import MAX_SCANNER_RESULT_BYTES, verify_scanner_result

expected = json.loads(sys.argv[1])
tenant, job, run_id = sys.argv[2:]
input_root = Path('/scan-input')
source = input_root / 'repository/requirements.txt'
assert staging_workers._mounted_read_only(source)
# The snapshot file itself is mode 0400. Creation tests the mount's write protection.
try:
    (input_root / 'readonly-probe').touch(exist_ok=False)
except OSError as exc:
    assert exc.errno == errno.EROFS
else:
    raise RuntimeError('Scanner input mount is writable')
assert not Path('/var/run/secrets/kubernetes.io/serviceaccount/token').exists()
assert not ({'DATABASE_URL', 'GEMINI_API_KEY', 'GITHUB_TOKEN'} & os.environ.keys())
marker = json.loads((input_root / 'ready.json').read_text())
assert (marker['identity']['tenant'], marker['identity']['job'], marker['run_id']) == (tenant, job, run_id)
output = '/scratch/trivy-result.json'
args = {'scanner': 'trivy', 'digest': marker['snapshot_sha256'], 'run_id': run_id, 'output': output,
        **marker['identity'], **expected}
sys.argv = ['staging_workers', 'scan', *(part for key, value in args.items()
            for part in ('--' + key.replace('_', '-'), value))]
assert staging_workers.main() == 0
with Path(output).open('rb') as stream:
    payload = stream.read(MAX_SCANNER_RESULT_BYTES + 1)
request = WorkerRequest(profile='scanner', scanner='trivy', run_id=run_id,
                        digest=marker['snapshot_sha256'], **marker['identity'])
result = verify_scanner_result(payload, request=request, result_sha256=hashlib.sha256(payload).hexdigest(),
                               source_coverage=marker['coverage'], scanner_artifacts=expected)
findings = result.findings
assert any(f.raw_details.get('pkg_name') == 'urllib3' for f in findings)
print(json.dumps({'positive_dependency_fixture': True, 'findings': len(findings), 'scanner_artifacts': expected,
                  'source_read_only': True, 'source_sha256': marker['snapshot_sha256'],
                  'result_binding_verified': True,
                  'production_certification': False}), flush=True)
time.sleep(6)
"""


def main(out):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Only run on a disposable GitHub-hosted K3s runner")
    helpers = run_path(str(Path(__file__).with_name("verify-worker-egress.py")))
    kubectl, template = helpers["kubectl"], helpers["pod_template"]
    namespace, name = helpers["WORKERS"], "offline-trivy-fixture"
    expected = (out / "trivy-worker-assets.json").read_text().strip()
    binding = [str(uuid4()) for _ in range(3)]
    pod = template(name, namespace, [EXECUTE, expected, *binding], {"repolens.io/workload": "scanner"})
    spec = pod["spec"]
    spec["activeDeadlineSeconds"] = 105
    spec["securityContext"]["fsGroup"] = 10001
    spec["volumes"] = [{"name": name, "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}
                       for name in ("scratch", "source")]
    scanner = spec["containers"][0]
    scratch = {"name": "scratch", "mountPath": "/scratch"}
    source = {"name": "source", "mountPath": "/scan-input"}
    scanner.update(name="trivy", image="repolens-trivy-worker:local",
                   volumeMounts=[scratch, {**source, "readOnly": True}],
                   env=[{"name": "ENVIRONMENT", "value": "development"}, {"name": "TMPDIR", "value": "/scratch"}])
    scanner["resources"]["limits"].update(cpu="1", memory="1Gi")
    spec["initContainers"] = [{**scanner, "name": "prepare", "image": "repolens-acquisition:local",
                               "volumeMounts": [scratch, source],
                               "command": ["python", "-I", "-B", "-c", PREPARE, *binding]}]
    kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod", **pod})
    try:
        stop = time.monotonic() + 110
        while time.monotonic() < stop:
            result = json.loads(kubectl("-n", namespace, "get", "pod", name, "-o", "json"))
            if result["status"]["phase"] in {"Succeeded", "Failed"}:
                break
            time.sleep(1)
        assert result["status"]["phase"] == "Succeeded"
        sandbox = helpers["host"]("k3s", "crictl", "pods", "--name", name, "-q").strip()
        runtime = json.loads(helpers["host"]("k3s", "ctr", "-n", "k8s.io", "containers", "info", sandbox))["Runtime"]["Name"]
        image_id = result["status"]["containerStatuses"][0]["imageID"]
        assert runtime == "io.containerd.runsc.v1" and image_id == (out / "trivy-worker-image.txt").read_text().split()[0]
        report = json.loads(kubectl("-n", namespace, "logs", name, "-c", "trivy").splitlines()[-1])
        (out / "worker-offline-trivy.json").write_text(json.dumps({**report, "runtime": runtime,
                                                                 "image_id": image_id}, indent=2) + "\n")
    finally:
        kubectl("-n", namespace, "get", "pod", name, "-o", "wide")
        for container in ("prepare", "trivy"):
            try:
                logs = kubectl("-n", namespace, "logs", name, "-c", container, "--tail=40")
                (out / f"offline-trivy-{container}.log").write_text(logs)
            except Exception as exc:
                print(f"No {container} log available: {type(exc).__name__}", file=sys.stderr)
        kubectl("-n", namespace, "delete", "pod", name, "--wait=true", "--timeout=30s")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
