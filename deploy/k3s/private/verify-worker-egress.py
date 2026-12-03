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
MIB = 1024 * 1024
MEMORY_RESERVE_MIB = 8
MIN_CALIBRATED_PAYLOAD_MIB = 16
NEAR_LIMIT_WINDOW_MIB = 12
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

page_size = os.sysconf('SC_PAGE_SIZE')
if sys.argv[1] == 'calibrated':
    print(json.dumps({'stage': 'baseline-ready'}), flush=True)
    target = int(sys.stdin.readline(8))
    assert 16 <= target < 64
else:
    target = int(sys.argv[1])
    sleep(5)
size = target * 1024 * 1024
print(json.dumps({'stage': 'allocation-started', 'page_size': page_size}), flush=True)
with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as pages:
    for offset in range(0, size, page_size):
        pages[offset:offset + 8] = (offset + 1).to_bytes(8, 'little')
    for offset in range(0, size, page_size):
        assert int.from_bytes(pages[offset:offset + 8], 'little') == offset + 1
    print(json.dumps({'stage': 'readback-complete', 'bytes': size}), flush=True)
    sleep(8)
"""
ACTUAL_GIT = """
import json, os, socket, sys
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

mode, proxy, github_address = sys.argv[1:]

def blocked(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return False
    except (TimeoutError, ConnectionRefusedError):
        return True

if mode == 'scanner':
    assert blocked(proxy, 3128) and blocked(github_address, 443)
    print(json.dumps({'proxy_denied': True, 'github_direct_denied': True}))
    sys.exit(0)

denied = []
for method, authority in [('CONNECT', 'forbidden.invalid:443'), ('CONNECT', 'github.com:80'),
                          ('CONNECT', '192.0.2.1:443'), ('GET', 'http://github.com/')]:
    with closing(HTTPConnection(proxy, 3128, timeout=8)) as connection:
        connection.request(method, authority, headers={'Host': authority} if method == 'CONNECT' else {})
        response = connection.getresponse()
        assert response.status == 403, (method, authority, response.status)
        denied.append({'method': method, 'authority': authority, 'status': response.status})
assert blocked(github_address, 443)
print(json.dumps({'github_direct_denied': True, 'proxy_rejections': denied}), flush=True)
os.environ['REPOLENS_STAGING_PUBLIC_GIT'] = '1'
os.environ['REPOLENS_STAGING_GIT_PROXY'] = proxy
from app.execution.staging_workers import acquire

binding = dict(tenant=str(uuid4()), job=str(uuid4()), branch='main',
               repository='https://github.com/yashaskn8/RepoLens.git')
clone = acquire(SimpleNamespace(**binding, commit=None, output='/scratch/clone.zip'))
commit = clone['identity']['commit']
restored = acquire(SimpleNamespace(**binding, commit=commit, output='/scratch/restore.zip'))
assert clone == restored
assert Path('/scratch/clone.zip').stat().st_size > 0
print(json.dumps({'canonical_clone': clone, 'exact_rehydration_equal': True,
                  'github_direct_denied': True, 'proxy_rejections': denied}))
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


def create_job(name, namespace, command, profile, *, deadline=80, ttl=300, scratch=None, memory_limit=None,
               image=None):
    template = pod_template(name, namespace, command, {"repolens.io/workload": profile})
    pod = template["spec"]
    worker = pod["containers"][0]
    if image:
        worker["image"] = image
    if memory_limit:
        worker["resources"]["limits"]["memory"] = memory_limit
    if scratch:
        pod["securityContext"]["fsGroup"] = 10001
        pod["volumes"] = [{"name": "scratch", "emptyDir": {"medium": "Memory", "sizeLimit": scratch}}]
        worker["volumeMounts"] = [{"name": "scratch", "mountPath": "/scratch"}]
        worker["env"] = [{"name": "TMPDIR", "value": "/scratch"}]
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
    create_job(name, WORKERS, [FILL_SCRATCH], "scanner", deadline=deadline_seconds, ttl=20, scratch="1Mi")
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
    create_job(next_job, WORKERS, [FRESH_SCRATCH], "scanner", ttl=20, scratch="1Mi")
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


def near_limit_target(sample, limit):
    baseline = sample.get("memory.current")
    if sample.get("memory.max") != limit * MIB or not isinstance(baseline, int) or baseline <= 0:
        raise ValueError("Near-limit calibration requires the bounded Pod's host memory accounting")
    target = (limit * MIB - baseline) // MIB - MEMORY_RESERVE_MIB
    if target < MIN_CALIBRATED_PAYLOAD_MIB:
        raise ValueError("Insufficient worker memory headroom for the calibrated control")
    return target


def run_memory_probe(runtime, target, limit, *, trial=1):
    calibrated = target is None
    workload = "calibrated" if calibrated else str(target)
    name = f"worker-memory-{runtime}-{workload}-{limit}-{trial}"
    template = pod_template(name, WORKERS, [MEMORY_LOAD, workload], {"repolens.io/workload": "scanner"})
    spec = template["spec"]
    spec["activeDeadlineSeconds"] = 55
    spec["containers"][0]["resources"]["limits"]["memory"] = f"{limit}Mi"
    if calibrated:
        spec["containers"][0]["stdin"] = True
    if runtime == "runc":
        spec.pop("runtimeClassName")
    since = f"@{int(time.time())}"
    attach = None
    kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod", **template})
    try:
        kubectl("-n", WORKERS, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=40s")
        pod = json.loads(kubectl("-n", WORKERS, "get", "pod", name, "-o", "json"))
        actual, groups = memory_cgroups(name, pod)
        assert actual == {"gvisor": "io.containerd.runsc.v1", "runc": "io.containerd.runc.v2"}[runtime], actual
        if calibrated:
            ready_by = time.monotonic() + 5
            while '"stage": "baseline-ready"' not in kubectl("-n", WORKERS, "logs", name):
                assert time.monotonic() < ready_by, "The memory probe did not reach its calibration barrier"
                time.sleep(0.25)
        samples = {"before": memory_stats(groups)}
        if calibrated:
            target = near_limit_target(samples["before"]["pod"], limit)
            # Attach supplies only the payload size to the waiting probe on stdin.
            attach = subprocess.Popen(
                ["sudo", "k3s", "kubectl", "-n", WORKERS, "attach", "-i", f"pod/{name}", "-c", "probe"],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True,
            )
            attach.stdin.write(f"{target}\n")
            attach.stdin.close()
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
        result = {"runtime": actual, "touched_target_mib": target, "limit_mib": limit, "phase": status["phase"],
                  "calibrated": calibrated, "trial": trial,
                  "reason": ended.get("reason", "ObservationTimeout"), "exit_code": ended.get("exitCode"),
                  "restarts": container["restartCount"],
                  "markers": [json.loads(line) for line in logs.splitlines() if line.startswith("{")],
                  "host_cgroups": cgroups, "host_samples": samples, "kernel_memcg_oom": kernel_events}
    finally:
        try:
            kubectl("-n", WORKERS, "delete", "pod", name, "--wait=true", "--timeout=30s")
        finally:
            if attach is not None:
                try:
                    attach.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    attach.kill()
                    attach.wait()
    result["pod_removed"] = not kubectl("-n", WORKERS, "get", "pod", name, "--ignore-not-found", "-o", "name").strip()
    return result


def memory_acceptance(result):
    target = result["touched_target_mib"]
    limit = result["limit_mib"]
    markers = [marker["stage"] for marker in result["markers"]]
    calibrated = result.get("calibrated", False)
    if calibrated:
        if not markers or markers.pop(0) != "baseline-ready":
            return False
    if result["restarts"] != 0 or not markers or markers[0] != "allocation-started":
        return False
    samples = result["host_samples"]
    if samples["before"].get("pod", {}).get("memory.max") != limit * 1024 * 1024:
        return False
    if any(swap != 0 for sample in samples.values() for node in sample.values()
           if (swap := node.get("memory.swap.current")) is not None):
        return False
    readback = samples.get("at_readback", {}).get("pod", {})
    if calibrated:
        try:
            expected = near_limit_target(samples["before"]["pod"], limit)
        except ValueError:
            return False
        charged = readback.get("memory.current")
        if target != expected or not isinstance(charged, int):
            return False
        if not (limit - NEAR_LIMIT_WINDOW_MIB) * MIB <= charged <= limit * MIB:
            return False
    if target > limit:
        pods = samples["terminal"].get("pod", {})
        oom = pods.get("memory.events", {}).get("oom_kill", 0) > 0 or bool(result["kernel_memcg_oom"])
        return (result["phase"] == "Failed" and result["reason"] == "OOMKilled"
                and result["exit_code"] == 137 and markers == ["allocation-started"] and oom)
    return (result["phase"] == "Succeeded" and result["exit_code"] == 0
            and markers == ["allocation-started", "readback-complete"]
            and result["markers"][-1]["bytes"] == target * 1024 * 1024
            and readback.get("memory.swap.current") == 0)


def verify_memory(out):
    result = {"scope": "disposable matched ARM64 workloads", "production_certification": False,
              "host_swap_configured": len(Path("/proc/swaps").read_text().splitlines()) > 1, "probes": []}
    path = out / "worker-memory.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    assert not result["host_swap_configured"], "The disposable worker node must have no active swap"
    for runtime in ("runc", "gvisor"):
        cases = ((16, 64, 1), (96, 192, 1), (96, 64, 1))
        cases += tuple((None, 64, trial) for trial in range(1, 4))
        for target, limit, trial in cases:
            try:
                observation = run_memory_probe(runtime, target, limit, trial=trial)
                observation["passed"] = observation["pod_removed"] and memory_acceptance(observation)
            except (AssertionError, KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"{runtime} {target}/{limit} MiB observation failed: {exc}", file=sys.stderr)
                observation = {"runtime": runtime, "touched_target_mib": target, "limit_mib": limit,
                               "calibrated": target is None, "trial": trial, "error": type(exc).__name__, "passed": False}
            result["probes"].append(observation)
            path.write_text(json.dumps(result, indent=2) + "\n")
    assert len(Path("/proc/swaps").read_text().splitlines()) == 1, "Swap activated during qualification"
    assert all(item["passed"] for item in result["probes"]), "Matched memory enforcement failed, see worker-memory.json"


def verify_actual_proxy(out):
    """Apply the shipped overlay on the disposable node with a pinned ARM64 Squid image."""
    image = "docker.io/ubuntu/squid@sha256:eecf35336788c1ab143566bca99ac58f213e9f17906a9a684346d7b323b6696c"
    placeholder = "invalid.invalid/repolens/squid@sha256:" + "0" * 64
    definition = Path("deploy/kubernetes/egress/proxy.yaml").read_text()
    assert definition.count(placeholder) == 1
    kubectl("delete", "namespace", EGRESS, "--ignore-not-found", "--timeout=75s")
    try:
        subprocess.run(["sudo", "k3s", "kubectl", "apply", "-f", "-"], check=True, text=True, timeout=30,
                       input=definition.replace(placeholder, image))
        kubectl("apply", "-f", "deploy/kubernetes/egress/policies.yaml")
        kubectl("-n", EGRESS, "rollout", "status", "deployment/github-egress", "--timeout=85s")
        proxy = str(ipaddress.IPv4Address(kubectl("-n", EGRESS, "get", "service", "github-egress",
                                                 "-o", "jsonpath={.spec.clusterIP}")))
        github_address = str(ipaddress.IPv4Address(host("getent", "ahostsv4", "github.com").split()[0]))
        image_id = kubectl("-n", EGRESS, "get", "pod", "-l", f"{CANARY_LABEL}={CANARY_NAME}",
                           "-o", "jsonpath={.items[0].status.containerStatuses[0].imageID}")
        assert image.rsplit("@", 1)[1] in image_id, image_id
        result = {"proxy_image": image, "runtime_image_id": image_id, "production_certification": False}
        for profile in ("acquisition", "scanner"):
            name = f"worker-actual-proxy-{profile}"
            create_job(name, WORKERS, [ACTUAL_GIT, profile, proxy, github_address], profile, deadline=95,
                       scratch="192Mi" if profile == "acquisition" else None, memory_limit="768Mi",
                       image="repolens-acquisition:local" if profile == "acquisition" else None)
            try:
                deadline = time.monotonic() + 105
                while time.monotonic() < deadline:
                    job = json.loads(kubectl("-n", WORKERS, "get", f"job/{name}", "-o", "json"))
                    conditions = {item["type"] for item in job.get("status", {}).get("conditions", [])
                                  if item["status"] == "True"}
                    if {"Complete", "Failed"} & conditions:
                        break
                    time.sleep(1)
                result[profile] = {"passed": "Complete" in conditions}
            finally:
                logs = kubectl("-n", WORKERS, "logs", f"job/{name}")
                (out / f"worker-actual-proxy-{profile}.log").write_text(logs)
            observations = [json.loads(line) for line in logs.splitlines() if line.startswith("{")]
            if result[profile]["passed"] or observations:
                result[profile]["observations"] = observations[-1]
            (out / "worker-actual-proxy.json").write_text(json.dumps(result, indent=2) + "\n")
        assert all(result[profile]["passed"] for profile in ("acquisition", "scanner")), result
    finally:
        logs = subprocess.run(["sudo", "k3s", "kubectl", "-n", EGRESS, "logs", "deployment/github-egress"],
                              capture_output=True, text=True, timeout=15)
        (out / "github-egress-proxy.log").write_text(logs.stdout + logs.stderr)
        kubectl("-n", WORKERS, "delete", "networkpolicy", "acquisition-to-github-proxy-only", "--ignore-not-found")
        kubectl("delete", "namespace", EGRESS, "--ignore-not-found", "--wait=false")


def main(out, acquisition_proxy=False):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Only run on the disposable GitHub-hosted K3s runner")
    if acquisition_proxy:
        verify_actual_proxy(out)
        return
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
    main(Path(sys.argv[1]), sys.argv[2:] == ["--acquisition-proxy"])
