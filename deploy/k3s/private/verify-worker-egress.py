"""Exercise the shipped acquisition egress selector on disposable hosted K3s."""

import errno
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import UUID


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
import json, mmap, os, sys
from time import sleep

size = int(sys.argv[1]) * 1024 * 1024
page_size = os.sysconf('SC_PAGE_SIZE')
sleep(5)
print(json.dumps({'stage': 'allocation-started', 'page_size': page_size}), flush=True)
with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as pages:
    for offset in range(0, size, page_size):
        pages[offset:offset + 8] = (offset + 1).to_bytes(8, 'little')
    for offset in range(0, size, page_size):
        assert int.from_bytes(pages[offset:offset + 8], 'little') == offset + 1
    print(json.dumps({'stage': 'readback-complete', 'bytes': size}), flush=True)
    sleep(8)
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


def host(*args):
    return subprocess.run(["sudo", *args], check=True, capture_output=True, text=True, timeout=12).stdout


def memory_cgroups(name, pod):
    """Map the containerd sandbox and workload tasks to the exact pod's host cgroup."""
    sandbox_id = host("k3s", "crictl", "pods", "--name", name, "-q").strip()
    workload_id = pod["status"]["containerStatuses"][0]["containerID"].removeprefix("containerd://")
    tasks = {parts[0]: int(parts[1]) for line in host("k3s", "ctr", "-n", "k8s.io", "tasks", "list").splitlines()[1:]
             if (parts := line.split())}
    actual = json.loads(host("k3s", "ctr", "-n", "k8s.io", "containers", "info", sandbox_id))["Runtime"]["Name"]
    groups = {}
    root = Path("/sys/fs/cgroup")
    uid = str(UUID(pod["metadata"]["uid"]))
    pod_names = {f"pod{uid}", f"kubepods-burstable-pod{uid.replace('-', '_')}.slice"}
    for label, identity in (("sandbox", sandbox_id), ("workload", workload_id)):
        pid = tasks[identity]
        assert pid > 1
        cgroup, = [line[3:] for line in host("cat", f"/proc/{pid}/cgroup").splitlines() if line.startswith("0::/")]
        member = root / cgroup.lstrip("/")
        assert ".." not in member.parts
        groups[label] = member
    pod_group, = [parent for parent in (groups["sandbox"], *groups["sandbox"].parents) if parent.name in pod_names]
    assert groups["workload"].is_relative_to(pod_group)
    groups["pod"] = pod_group
    return actual, groups


def memory_stats(groups):
    samples = {}
    for label, member in groups.items():
        sample = {}
        for field in ("memory.current", "memory.peak", "memory.max", "memory.swap.current", "memory.swap.max",
                      "memory.events", "memory.stat"):
            try:
                value = (member / field).read_text().strip()
            except FileNotFoundError:
                continue
            if field in {"memory.events", "memory.stat"}:
                stats = {key: int(number) for key, number in (line.split() for line in value.splitlines())}
                keys = {"anon", "file", "shmem", "kernel", "max", "oom", "oom_kill"}
                sample[field] = {key: number for key, number in stats.items() if key in keys}
            else:
                sample[field] = value if value == "max" else int(value)
        samples[label] = sample
    return samples


def pod_kernel_oom_events(log, pod_cgroup):
    """Retain only memory-controller kills limited to and inside the exact Pod."""
    root = "/" + pod_cgroup
    events = []
    for line in log.splitlines():
        _, marker, record = line.partition("oom-kill:constraint=CONSTRAINT_MEMCG,")
        if not marker:
            continue
        fields = dict(item.split("=", 1) for item in record.split(",") if "=" in item)
        limit, task = fields.get("oom_memcg", ""), fields.get("task_memcg", "")
        if all(value == root or value.startswith(root + "/") for value in (limit, task)):
            events.append({"limit_cgroup": limit, "task_cgroup": task})
    return events


def run_memory_probe(runtime, target, limit):
    name = f"worker-memory-{runtime}-{target}-{limit}"
    template = pod_template(name, WORKERS, [MEMORY_LOAD, str(target)], {"repolens.io/workload": "scanner"})
    spec = template["spec"]
    spec["activeDeadlineSeconds"] = 55
    spec["containers"][0]["resources"]["limits"]["memory"] = f"{limit}Mi"
    if runtime == "runc":
        spec.pop("runtimeClassName")
    since = f"@{int(time.time())}"
    kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod", **template})
    try:
        kubectl("-n", WORKERS, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=40s")
        pod = json.loads(kubectl("-n", WORKERS, "get", "pod", name, "-o", "json"))
        actual, groups = memory_cgroups(name, pod)
        assert actual == {"gvisor": "io.containerd.runsc.v1", "runc": "io.containerd.runc.v2"}[runtime], actual
        samples = {"before": memory_stats(groups)}
        deadline = time.monotonic() + 38
        while time.monotonic() < deadline:
            pod = json.loads(kubectl("-n", WORKERS, "get", "pod", name, "-o", "json"))
            status = pod["status"]
            if "at_readback" not in samples:
                logs = kubectl("-n", WORKERS, "logs", name)
                if '"stage": "readback-complete"' in logs:
                    samples["at_readback"] = memory_stats(groups)
            if status["phase"] in {"Succeeded", "Failed"}:
                break
            time.sleep(0.7)
        container = status["containerStatuses"][0]
        ended = container["state"].get("terminated", {})
        samples["terminal"] = memory_stats(groups)
        cgroups = {label: str(path.relative_to("/sys/fs/cgroup")) for label, path in groups.items()}
        kernel_events = pod_kernel_oom_events(host("journalctl", "-k", "-b", "--since", since,
                                                 "--no-pager", "-o", "cat"), cgroups["pod"])
        return {"runtime": actual, "touched_target_mib": target, "limit_mib": limit, "phase": status["phase"],
                "reason": ended.get("reason", "ObservationTimeout"), "exit_code": ended.get("exitCode"),
                "restarts": container["restartCount"],
                "markers": [json.loads(line) for line in logs.splitlines() if line.startswith("{")],
                "host_cgroups": cgroups, "host_samples": samples, "kernel_memcg_oom": kernel_events}
    finally:
        kubectl("-n", WORKERS, "delete", "pod", name, "--wait=true", "--timeout=30s")


def memory_acceptance(result):
    target = result["touched_target_mib"]
    limit = result["limit_mib"]
    markers = [marker["stage"] for marker in result["markers"]]
    if result["restarts"] != 0 or not markers or markers[0] != "allocation-started":
        return False
    samples = result["host_samples"]
    if samples["before"].get("pod", {}).get("memory.max") != limit * 1024 * 1024:
        return False
    if any(swap != 0 for sample in samples.values() for node in sample.values()
           if (swap := node.get("memory.swap.current")) is not None):
        return False
    if target > limit:
        pods = samples["terminal"].get("pod", {})
        oom = pods.get("memory.events", {}).get("oom_kill", 0) > 0 or bool(result["kernel_memcg_oom"])
        return (result["phase"] == "Failed" and result["reason"] == "OOMKilled"
                and result["exit_code"] == 137 and markers == ["allocation-started"] and oom)
    return (result["phase"] == "Succeeded" and result["exit_code"] == 0
            and markers == ["allocation-started", "readback-complete"]
            and result["markers"][-1]["bytes"] == target * 1024 * 1024
            and samples.get("at_readback", {}).get("pod", {}).get("memory.swap.current") == 0)


def verify_memory(out):
    result = {"scope": "disposable matched ARM64 workloads", "production_certification": False,
              "host_swap_configured": len(Path("/proc/swaps").read_text().splitlines()) > 1, "probes": []}
    path = out / "worker-memory.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    assert not result["host_swap_configured"], "The disposable worker node must have no active swap"
    for runtime in ("runc", "gvisor"):
        # Under the 64 MiB limit, runsc itself was charged about 31 MiB and runc about 9 MiB.
        near = 28 if runtime == "gvisor" else 48
        for target, limit in ((16, 64), (near, 64), (96, 192), (96, 64)):
            try:
                observation = run_memory_probe(runtime, target, limit)
                observation["passed"] = memory_acceptance(observation)
            except (AssertionError, KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"{runtime} {target}/{limit} MiB observation failed: {exc}", file=sys.stderr)
                observation = {"runtime": runtime, "touched_target_mib": target, "limit_mib": limit,
                               "error": type(exc).__name__, "passed": False}
            result["probes"].append(observation)
            path.write_text(json.dumps(result, indent=2) + "\n")
    assert len(Path("/proc/swaps").read_text().splitlines()) == 1, "Swap activated during qualification"
    assert all(item["passed"] for item in result["probes"]), "Matched memory enforcement failed, see worker-memory.json"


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
        verify_memory(out)
    finally:
        kubectl("-n", WORKERS, "delete", "networkpolicy", "acquisition-to-github-proxy-only", "--ignore-not-found")
        kubectl("delete", "namespace", EGRESS, "--wait=false")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
