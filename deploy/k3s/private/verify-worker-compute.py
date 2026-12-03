"""Verify CPU and PID ceilings in matched disposable ARM64 worker Pods."""

import errno
import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import time


CPU_SECONDS = 8
PID_LIMIT = 256
MAX_CHILDREN = 264
CPU_LOAD = """
import json, sys, time

duration = int(sys.argv[1])
time.sleep(5)
end = time.monotonic() + duration
counter = 0
while time.monotonic() < end:
    counter += 1
print(json.dumps({'stage': 'sample', 'seconds': duration, 'iterations': counter}), flush=True)
time.sleep(7)
"""
PID_LOAD = """
import errno, json, os, signal, sys, time

children = []
failure = None
try:
    time.sleep(5)
    for _ in range(int(sys.argv[1])):
        try:
            child = os.fork()
        except OSError as exc:
            failure = exc.errno
            break
        if child == 0:
            time.sleep(30)
            os._exit(0)
        children.append(child)
    print(json.dumps({'stage': 'sample', 'started': len(children), 'fork_errno': failure}), flush=True)
    time.sleep(7)
finally:
    for child in children:
        try:
            os.kill(child, signal.SIGTERM)
        except ProcessLookupError:
            pass
    cleaned = sum(os.waitpid(child, 0)[0] == child for child in children)
    print(json.dumps({'stage': 'cleanup', 'cleaned': cleaned}), flush=True)
"""


def pid_limit_enforced(guest, cgroup):
    return (cgroup["limit"] == PID_LIMIT and cgroup["held_count"] <= PID_LIMIT
            and cgroup["held_events"] > cgroup["before_events"] and guest["fork_errno"] == errno.EAGAIN
            and 0 < guest["started"] < MAX_CHILDREN and guest["cleaned"] == guest["started"])


def cpu_limit_enforced(limit, before, after, seconds):
    quota, period = limit.split()
    return (quota.isdigit() and int(quota) * 5 == int(period)
            and after["nr_throttled"] > before["nr_throttled"]
            and 100_000 * seconds <= after["usage_usec"] - before["usage_usec"] <= 270_000 * seconds)


def counters(path):
    return {key: int(value) for key, value in (row.split() for row in path.read_text().splitlines())}


def probe(helpers, runtime, resource):
    kubectl, template, locate = (helpers[key] for key in ("kubectl", "pod_template", "memory_cgroups"))
    workers = helpers["WORKERS"]
    name = f"worker-compute-{runtime}-{resource}"
    command, budget = (CPU_LOAD, CPU_SECONDS) if resource == "cpu" else (PID_LOAD, MAX_CHILDREN)
    pod = template(name, workers, [command, str(budget)], {"repolens.io/workload": "scanner"})
    pod["spec"]["activeDeadlineSeconds"] = 65
    pod["spec"]["containers"][0]["resources"]["limits"]["memory"] = "768Mi"
    if runtime == "runc":
        del pod["spec"]["runtimeClassName"]
    kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "Pod", **pod})
    try:
        kubectl("-n", workers, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=40s")
        pod = json.loads(kubectl("-n", workers, "get", "pod", name, "-o", "json"))
        actual, groups = locate(name, pod)
        assert actual == {"runc": "io.containerd.runc.v2", "gvisor": "io.containerd.runsc.v1"}[runtime]
        group = groups["pod"]
        key = "cpu.stat" if resource == "cpu" else "pids.events"
        before = counters(group / key)
        result = {"runtime": actual, "resource": resource,
                  "host_pod_cgroup": str(group.relative_to("/sys/fs/cgroup")), "before": before, "passed": False}
        if resource == "cpu":
            result["limit"] = (group / "cpu.max").read_text().strip()
        else:
            limit = (group / "pids.max").read_text().strip()
            result["limit"] = int(limit) if limit.isdigit() else limit
        stop = time.monotonic() + 45
        while time.monotonic() < stop:
            pod = json.loads(kubectl("-n", workers, "get", "pod", name, "-o", "json"))
            logs = kubectl("-n", workers, "logs", name)
            markers = {row["stage"]: row for line in logs.splitlines() if line.startswith("{")
                       for row in (json.loads(line),)}
            if "sample" in markers and "held" not in result:
                result["held"] = counters(group / key)
                if resource == "pids":
                    result["held_count"] = int((group / "pids.current").read_text())
            if pod["status"]["phase"] in {"Succeeded", "Failed"}:
                break
            time.sleep(0.5)
        result["markers"] = markers
        result["phase"] = pod["status"]["phase"]
        container = pod["status"]["containerStatuses"][0]
        if result["phase"] != "Succeeded" or container["restartCount"] != 0 or "held" not in result:
            return result
        if resource == "cpu":
            result["passed"] = (markers["sample"]["iterations"] > 0 and markers["sample"]["seconds"] == CPU_SECONDS
                                and cpu_limit_enforced(result["limit"], before, result["held"], CPU_SECONDS))
        elif "cleanup" in markers:
            result["passed"] = pid_limit_enforced({**markers["sample"], **markers["cleanup"]}, {
                "limit": result["limit"], "held_count": result["held_count"],
                "before_events": before["max"], "held_events": result["held"]["max"],
            })
        return result
    finally:
        kubectl("-n", workers, "delete", "pod", name, "--wait=true", "--timeout=30s")


def main(out):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Only run on the disposable GitHub-hosted K3s runner")
    helpers = run_path(str(Path(__file__).with_name("verify-worker-egress.py")))
    results = []
    for runtime in ("runc", "gvisor"):
        for resource in ("cpu", "pids"):
            try:
                result = probe(helpers, runtime, resource)
            except (AssertionError, KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"{runtime} {resource} observation failed: {exc}", file=sys.stderr)
                result = {"runtime": runtime, "resource": resource, "error": type(exc).__name__, "passed": False}
            results.append(result)
            (out / "worker-compute.json").write_text(json.dumps({"production_certification": False,
                                                               "probes": results}, indent=2) + "\n")
    if not all(item["passed"] for item in results):
        raise SystemExit("Actual CPU/PID limits did not qualify; see worker-compute.json")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
