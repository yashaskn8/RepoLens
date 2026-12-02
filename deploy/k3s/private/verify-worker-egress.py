"""Exercise the shipped acquisition egress selector on disposable hosted K3s."""

import errno
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time


WORKERS = "repolens-workers"
EGRESS = "repolens-egress"
CONTROL = "repolens-control"
CANARY_LABEL = "app.kubernetes.io/name"
CANARY_NAME = "repolens-github-egress"
SERVER = """
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

class Marker(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.send_header('X-RepoLens-Canary', 'disposable')
        self.end_headers()
    def log_message(self, *args):
        pass

with ExitStack() as context:
    secondary = context.enter_context(HTTPServer(('0.0.0.0', 3129), Marker))
    primary = context.enter_context(HTTPServer(('0.0.0.0', 3128), Marker))
    Thread(target=secondary.serve_forever, daemon=True).start()
    primary.serve_forever()
"""
CLIENT = """
from http.client import HTTPConnection
import json, sys

mode, allowed, other = sys.argv[1:]
expected = {'control': [True, True, True], 'acquisition': [True, False, False],
            'scanner': [False, False, False]}[mode]
observed = []
for ip, port in ((allowed, 3128), (allowed, 3129), (other, 3128)):
    connection = HTTPConnection(ip, port, timeout=3)
    try:
        connection.request('GET', '/')
        response = connection.getresponse()
        assert response.status == 204 and response.getheader('X-RepoLens-Canary') == 'disposable'
        observed.append(True)
    except (TimeoutError, ConnectionRefusedError):
        observed.append(False)
    finally:
        connection.close()
assert observed == expected, (mode, expected, observed)
print(json.dumps(dict(zip(('selected_port', 'other_port', 'other_pod'), observed))))
"""
FILL_SCRATCH = """
import errno, json, os, time
from pathlib import Path

scratch = Path('/scratch')
budget = 1024 * 1024
volume = os.statvfs(scratch)
assert volume.f_blocks * volume.f_frsize == budget
marker = scratch / 'quota-marker'
with marker.open('xb', buffering=0) as stream:
    assert stream.write(b'x' * budget) == budget
    try:
        stream.write(b'x')
    except OSError as exc:
        assert exc.errno == errno.ENOSPC
    else:
        raise RuntimeError('Job scratch allowed a write above its limit')
assert marker.stat().st_size == budget
print(json.dumps({'scratch_limit_bytes': budget, 'overflow_errno': errno.ENOSPC}), flush=True)
time.sleep(60)
"""
FRESH_SCRATCH = """
from pathlib import Path

scratch = Path('/scratch')
assert not any(scratch.iterdir())
(scratch / 'fresh').write_bytes(b'next isolated job')
"""
MEMORY_LOAD = """
from time import sleep

page_bytes = 4096
block_bytes = 1024 * 1024
held = []
sleep(8)
print('allocation-started', flush=True)
for _ in range(96):
    block = bytearray(block_bytes)
    for page in range(0, block_bytes, page_bytes):
        block[page] = 1
    held.append(block)
assert len(held) == 96
print('resident-target-reached', flush=True)
sleep(2)
"""


def kubectl(*args, body=None):
    return subprocess.run(
        ["sudo", "k3s", "kubectl", *args], input=json.dumps(body) if body else None,
        check=True, text=True, stdout=subprocess.PIPE, timeout=110,
    ).stdout


def pod_template(name, namespace, command, labels, *, readiness=False):
    container = {
        "name": "probe", "image": "repolens-backend:local", "imagePullPolicy": "Never",
        "command": ["python", "-I", "-B", "-c", *command],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]}},
        "resources": {
            "requests": {"cpu": "50m", "memory": "32Mi", "ephemeral-storage": "1Mi"},
            "limits": {"cpu": "200m", "memory": "64Mi", "ephemeral-storage": "8Mi"},
        },
    }
    if readiness:
        container["readinessProbe"] = {"tcpSocket": {"port": 3128}, "periodSeconds": 1}
    spec = {
        "runtimeClassName": "repolens-sandbox", "automountServiceAccountToken": False,
        "enableServiceLinks": False, "restartPolicy": "Never", "terminationGracePeriodSeconds": 2,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                            "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [container],
    }
    if namespace == WORKERS:
        spec["serviceAccountName"] = "repolens-worker"
    return {"metadata": {"name": name, "namespace": namespace, "labels": labels}, "spec": spec}


def create_job(name, namespace, command, profile, *, deadline=80, ttl=300, scratch=False):
    template = pod_template(name, namespace, command, {"repolens.io/workload": profile})
    if scratch:
        pod = template["spec"]
        pod["securityContext"]["fsGroup"] = 10001
        pod["volumes"] = [{"name": "scratch", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}}]
        pod["containers"][0]["volumeMounts"] = [{"name": "scratch", "mountPath": "/scratch"}]
    kubectl("create", "-f", "-", body={
        "apiVersion": "batch/v1", "kind": "Job", "metadata": template["metadata"],
        "spec": {"activeDeadlineSeconds": deadline, "ttlSecondsAfterFinished": ttl,
                 "backoffLimit": 0, "template": {"metadata": {"labels": template["metadata"]["labels"]},
                                                "spec": template["spec"]}},
    })


def run_probe(mode, namespace, allowed, other, *, suffix=""):
    name = f"worker-egress-{mode}{suffix}"
    create_job(name, namespace, [CLIENT, mode, allowed, other], mode)
    kubectl("-n", namespace, "wait", "--for=condition=complete", f"job/{name}", "--timeout=85s")
    return json.loads(kubectl("-n", namespace, "logs", f"job/{name}"))


def deadline_evidence():
    name = "worker-job-deadline"
    deadline_seconds = 30
    create_job(name, WORKERS, [FILL_SCRATCH], "scanner", deadline=deadline_seconds, ttl=20, scratch=True)
    started = time.monotonic()
    while True:
        pods = json.loads(kubectl("-n", WORKERS, "get", "pods", "-l", f"batch.kubernetes.io/job-name={name}",
                                  "-o", "json"))["items"]
        assert len(pods) <= 1
        if pods and pods[0]["status"]["phase"] == "Running":
            pod = pods[0]["metadata"]["name"]
            assert pods[0]["status"]["containerStatuses"][0]["restartCount"] == 0
            logs = kubectl("-n", WORKERS, "logs", pod).strip()
            if logs:
                scratch_result = json.loads(logs)
                assert scratch_result == {"scratch_limit_bytes": 1024 * 1024, "overflow_errno": errno.ENOSPC}
                break
        assert time.monotonic() - started < deadline_seconds - 5, "Deadline Job never reached Running"
        time.sleep(1)
    kubectl("-n", WORKERS, "wait", "--for=condition=failed", f"job/{name}", "--timeout=65s")
    conditions = json.loads(kubectl("-n", WORKERS, "get", "job", name, "-o", "json"))["status"]["conditions"]
    assert any(item["type"] == "Failed" and item["status"] == "True" and item["reason"] == "DeadlineExceeded"
               for item in conditions), conditions
    started = time.monotonic()
    for resource in ((f"job/{name}",), (f"pod/{pod}",), ("pods", "-l", f"batch.kubernetes.io/job-name={name}")):
        while kubectl("-n", WORKERS, "get", *resource, "--ignore-not-found", "-o", "name").strip():
            assert time.monotonic() - started < 55, f"TTL cleanup left {' '.join(resource)}"
            time.sleep(1)
    cleanup_seconds = round(time.monotonic() - started, 3)
    next_job = "worker-job-fresh-scratch"
    create_job(next_job, WORKERS, [FRESH_SCRATCH], "scanner", ttl=20, scratch=True)
    kubectl("-n", WORKERS, "wait", "--for=condition=complete", f"job/{next_job}", "--timeout=85s")
    return {"termination_reason": "DeadlineExceeded", "pod_restarts_at_start": 0,
            "job_and_pod_removed": True, "configured_deadline_seconds": deadline_seconds, "configured_ttl_seconds": 20,
            "cleanup_observation_seconds": cleanup_seconds,
            "scratch": {**scratch_result, "subsequent_job_mount_empty_and_writable": True}}


def memory_evidence():
    """Exercise two real gVisor Pods against the same bounded resident workload."""
    results = {}
    for name, limit, expected_phase in (
        ("worker-memory-control", "192Mi", "Succeeded"),
        ("worker-memory-limited", "64Mi", "Failed"),
    ):
        template = pod_template(name, WORKERS, [MEMORY_LOAD], {"repolens.io/workload": "scanner"})
        spec = template["spec"]
        spec["activeDeadlineSeconds"] = 60
        spec["containers"][0]["resources"]["limits"]["memory"] = limit
        kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod", **template})
        try:
            kubectl("-n", WORKERS, "wait", "--for=jsonpath={.status.phase}=Running", f"pod/{name}", "--timeout=40s")
            placement = sandbox_cgroup(name)
            # Observe either terminal outcome promptly, including an unexpectedly successful workload.
            deadline = time.monotonic() + 36
            while True:
                status = json.loads(kubectl("-n", WORKERS, "get", "pod", name, "-o", "json"))["status"]
                if status["phase"] in {"Succeeded", "Failed"}:
                    break
                assert time.monotonic() < deadline, "Memory workload did not terminate"
                time.sleep(0.5)
            container = status["containerStatuses"][0]
            ended = container["state"]["terminated"]
            markers = kubectl("-n", WORKERS, "logs", name).splitlines()
            assert status["phase"] == expected_phase, (name, placement, ended["reason"], markers)
            assert container["restartCount"] == 0 and markers and markers[0] == "allocation-started"
            if expected_phase == "Succeeded":
                assert ended["exitCode"] == 0 and markers == ["allocation-started", "resident-target-reached"]
            else:
                assert ended["reason"] == "OOMKilled" and ended["exitCode"] == 137 and markers == ["allocation-started"]
            results[name] = {"configured_limit": limit, "phase": status["phase"], "exit_code": ended["exitCode"],
                             "termination_reason": ended["reason"], "restarts": container["restartCount"],
                             "sandbox_cgroup": placement}
        except (AssertionError, subprocess.CalledProcessError):
            print(kubectl("-n", WORKERS, "get", "pod", name, "-o", "jsonpath={.status}"), file=sys.stderr)
            raise
        finally:
            kubectl("-n", WORKERS, "delete", "pod", name, "--ignore-not-found", "--wait=false")
    return {"resident_target_bytes": 96 * 1024 * 1024, "pods": results, "production_certification": False}


def sandbox_cgroup(name):
    def host(*args):
        return subprocess.run(["sudo", *args], check=True, capture_output=True, text=True, timeout=12).stdout

    identity = host("k3s", "crictl", "pods", "--name", name, "-q").strip()
    assert len(identity) == 64 and all(c in "0123456789abcdef" for c in identity), "Missing unique sandbox ID"
    tasks = host("k3s", "ctr", "-n", "k8s.io", "tasks", "list")
    pid, = [int(parts[1]) for line in tasks.splitlines() if (parts := line.split()) and parts[0] == identity]
    assert pid > 1
    cgroup, = [line[3:] for line in host("cat", f"/proc/{pid}/cgroup").splitlines() if line.startswith("0::/")]
    assert ".." not in Path(cgroup).parts
    member = Path("/sys/fs/cgroup") / cgroup.lstrip("/")
    limits = []
    while member != Path("/sys"):
        path = member / "memory.max"
        if path.is_file():
            limits.append(host("cat", str(path)).strip())
        member = member.parent
    assert limits, "No host cgroup v2 memory hierarchy found"
    return {"path": cgroup, "memory_max_chain": limits}


def main(out):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Only run on the disposable GitHub-hosted K3s runner")
    kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": EGRESS, "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
    }})
    # The receiver namespace has no ingress policy. Isolate worker egress
    # from the proxy's separate ingress rules, using the exact shipped policy.
    contents = Path("deploy/kubernetes/egress/policies.yaml").read_text()
    policies = [doc for doc in contents.split("\n---\n") if "name: acquisition-to-github-proxy-only\n" in doc]
    assert len(policies) == 1
    subprocess.run(["sudo", "k3s", "kubectl", "create", "-f", "-"], input=policies[0],
                   check=True, text=True, timeout=30)
    try:
        addresses = []
        for name, label in (("allowed-proxy-canary", CANARY_NAME), ("unselected-proxy-canary", "unselected")):
            kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod",
                    **pod_template(name, EGRESS, [SERVER], {CANARY_LABEL: label}, readiness=True)})
            kubectl("-n", EGRESS, "wait", "--for=condition=ready", f"pod/{name}", "--timeout=65s")
            addresses.append(str(ipaddress.IPv4Address(kubectl("-n", EGRESS, "get", "pod", name,
                                                                "-o", "jsonpath={.status.podIP}"))))
        profiles = {mode: run_probe(mode, namespace, *addresses) for mode, namespace in (
            ("control", CONTROL), ("acquisition", WORKERS), ("scanner", WORKERS),
        )}
        profiles["control_after"] = run_probe("control", CONTROL, *addresses, suffix="-after")
        out.mkdir(parents=True, exist_ok=True)
        (out / "worker-egress.json").write_text(json.dumps({"reached": profiles,
            "destination": "synthetic_in_cluster_canaries", "production_certification": False}, indent=2) + "\n")
        (out / "worker-job-cleanup.json").write_text(json.dumps({**deadline_evidence(),
            "production_certification": False}, indent=2) + "\n")
        (out / "worker-memory.json").write_text(json.dumps(memory_evidence(), indent=2) + "\n")
    finally:
        kubectl("-n", WORKERS, "delete", "networkpolicy", "acquisition-to-github-proxy-only", "--ignore-not-found")
        kubectl("delete", "namespace", EGRESS, "--wait=false")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
