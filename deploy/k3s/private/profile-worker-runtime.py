"""Paired default runtime and gVisor measurements on an ephemeral hosted K3s runner."""
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from time import perf_counter

NAMESPACE = "repolens-workers"
RUNS = 3
WORKLOAD = r"""
import hashlib, json, os, resource, statistics, tempfile, time

samples = []
payload = b"repolens-passive-fixture".ljust(64 * 1024, b"x")
expected = hashlib.sha256(payload).digest()
with tempfile.TemporaryFile(dir="/scratch") as stream:
    for index in range(25):
        start = time.perf_counter_ns()
        cpu = time.process_time_ns()
        for _ in range(8):
            stream.seek(0)
            stream.write(payload)
            stream.flush()
            stream.seek(0)
            if hashlib.sha256(stream.read(len(payload))).digest() != expected:
                raise RuntimeError("Synthetic round-trip mismatch")
        if index >= 5:
            samples.append({"wall_ns": time.perf_counter_ns() - start, "process_ns": time.process_time_ns() - cpu})
print(json.dumps({"samples": samples, "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))
"""


def kubectl(*args, payload=None):
    return subprocess.run(
        ["sudo", "k3s", "kubectl", "-n", NAMESPACE, *args],
        input=payload, capture_output=True, text=True, check=True, timeout=115,
    ).stdout


def measure(runtime, trial):
    name = f"runtime-profile-{runtime}-{trial}"
    settings = {
        "serviceAccountName": "repolens-worker",
        "automountServiceAccountToken": False, "enableServiceLinks": False,
        "restartPolicy": "Never", "activeDeadlineSeconds": 90, "terminationGracePeriodSeconds": 2,
        "securityContext": {
            "runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [{
            "name": "profile", "image": "repolens-backend:local", "imagePullPolicy": "Never",
            "command": ["python", "-I", "-B", "-c",
                        "import signal,time; signal.signal(signal.SIGTERM, lambda *_: exit(0)); time.sleep(90)"],
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "32Mi"},
                          "limits": {"cpu": "500m", "memory": "256Mi", "ephemeral-storage": "64Mi"}},
            "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}],
        }],
        "volumes": [{"name": "scratch", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}],
    }
    if runtime == "gvisor":
        settings["runtimeClassName"] = "repolens-sandbox"
    manifest = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": settings}
    start = perf_counter()
    kubectl("create", "-f", "-", payload=json.dumps(manifest))
    try:
        kubectl("wait", "--for=condition=Ready", f"pod/{name}", "--timeout=60s")
        ready_ms = (perf_counter() - start) * 1000
        pod = kubectl("get", "pod", name, "-o", "json")
        sandbox_id = subprocess.check_output(["sudo", "k3s", "crictl", "pods", "--name", name, "-q"], text=True, timeout=15).strip()
        inspection = subprocess.check_output(["sudo", "k3s", "ctr", "-n", "k8s.io", "containers", "info", sandbox_id],
                                             text=True, timeout=15)
        actual = json.loads(inspection)["Runtime"]["Name"]
        assert actual == ("io.containerd.runsc.v1" if runtime == "gvisor" else "io.containerd.runc.v2"), actual
        result = json.loads(kubectl("exec", name, "--", "python", "-I", "-B", "-c", WORKLOAD))
        result.update({"variant": runtime, "trial": trial, "runtime": actual,
                       "ready_ms": ready_ms, "image_id": json.loads(pod)["status"]["containerStatuses"][0]["imageID"]})
        return result
    finally:
        kubectl("delete", "pod", name, "--wait=true", "--timeout=35s")
        assert kubectl("get", "pod", name, "--ignore-not-found", "-o", "name") == ""


def main(output):
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    observations = [
        measure(runtime, trial)
        for trial in range(1, RUNS + 1)
        for runtime in (("default", "gvisor") if trial % 2 else ("gvisor", "default"))
    ]
    assert len({observation["image_id"] for observation in observations}) == 1
    summary = {}
    for runtime in ("default", "gvisor"):
        rows = [row for row in observations if row["variant"] == runtime]
        timings = [sample["wall_ns"] for row in rows for sample in row["samples"]]
        p95 = statistics.quantiles(timings, n=100, method="inclusive")[94]
        cpu_times = [sample["process_ns"] for row in rows for sample in row["samples"]]
        summary[runtime] = {"median_ready_ms": statistics.median(row["ready_ms"] for row in rows),
                            "p95_workload_ns": p95,
                            "median_workload_throughput_cycles_per_second": 8e9 / statistics.median(timings),
                            "median_process_cpu_ns": statistics.median(cpu_times),
                            "median_workload_ns": statistics.median(timings),
                            "min_max_workload_ns": [min(timings), max(timings)],
                            "median_reported_peak_rss_kib": statistics.median(row["peak_rss_kib"] for row in rows)}
    output.write_text(json.dumps({
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "subject": "eight 64KiB tmpfs write/read/SHA-256 cycles, single process per trial",
        "machine": platform.machine(), "kernel": platform.release(), "trial_pairs": RUNS,
        "warmup_operations_per_pod": 5, "measured_operations_per_pod": 20,
        "concurrency": 1, "runtime_version": subprocess.check_output(["runsc", "--version"], text=True).strip(),
        "observations": observations, "summary": summary, "production_certification": False,
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))



