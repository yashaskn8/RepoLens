"""Check acceptance criteria for bounded hosted CPU and process probes."""

from pathlib import Path
from runpy import run_path


def test_pid_limit_requires_both_guest_rejection_and_kernel_accounting():
    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    accepts = checks["pid_limit_enforced"]
    guest = {"started": 247, "fork_errno": 11, "cleaned": 247}
    cgroup = {"limit": 256, "before_events": 0, "held_events": 1, "held_count": 256}
    assert accepts(guest, cgroup)
    assert not accepts({**guest, "started": 264, "fork_errno": None}, cgroup)
    assert not accepts({**guest, "cleaned": 0}, cgroup)
    assert not accepts(guest, {**cgroup, "held_events": 0})
    assert not accepts(guest, {**cgroup, "limit": "max"})


def test_cpu_limit_requires_throttling_and_correct_effective_budget():
    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    accepts = checks["cpu_limit_enforced"]
    before = {"usage_usec": 100_000, "nr_throttled": 1}
    after = {"usage_usec": 1_800_000, "nr_throttled": 64}
    assert accepts("20000 100000", before, after, 8)
    assert not accepts("max 100000", before, after, 8)
    assert not accepts("40000 100000", before, after, 8)
    assert not accepts("20000 100000", before, {**after, "nr_throttled": 1}, 8)
    assert not accepts("20000 100000", before, {**after, "usage_usec": 4_000_000}, 8)


def test_guest_process_limit_accepts_below_limit_and_requires_recovery_after_rejection():
    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    accepts = checks["guest_pid_limit_enforced"]
    info = {"rlimit": [32, 32], "hard_raise_denied": True}
    below = {"started": 8, "fork_errno": None, "cleaned": 8, "subsequent_process": True}
    above = {"started": 31, "fork_errno": 11, "cleaned": 31, "subsequent_process": True}
    assert accepts(info, below, 8)
    assert accepts(info, above, 44)
    assert not accepts(info, {**above, "fork_errno": None}, 44)
    assert not accepts(info, {**above, "subsequent_process": False}, 44)
    assert not accepts({**info, "hard_raise_denied": False}, above, 44)


def test_host_process_proof_requires_exact_saturation_cleanup_and_no_memory_kill():
    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    accepts = checks["host_pid_limit_enforced"]
    observation = {
        "limit": 256, "migration_bound": True,
        "before_count": 9, "before_events": 0, "held_count": 256, "held_events": 1,
        "started": 247, "fork_errno": 11, "cleaned": 247, "cleanup_count": 9,
        "subsequent_process": True, "oom_kills": 0,
    }
    assert accepts(observation)
    for field, value in (
        ("limit", 255), ("held_count", 255), ("held_events", 0), ("fork_errno", None),
        ("cleaned", 246), ("cleanup_count", 10), ("subsequent_process", False),
        ("migration_bound", False), ("oom_kills", 1),
    ):
        assert not accepts({**observation, field: value})


def test_host_process_proof_allows_non_lowering_workload_limit_and_rejects_lower_ceiling():
    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    accepts = checks["host_pid_limit_enforced"]
    observation = {
        "limit": 256, "migration_bound": True,
        "before_count": 9, "before_events": 0, "held_count": 256, "held_events": 1,
        "started": 247, "fork_errno": 11, "cleaned": 247, "cleanup_count": 9,
        "subsequent_process": True, "oom_kills": 0,
    }
    for valid_workload_limit in ("max", 256, 4915):
        assert accepts({**observation, "workload_limit": valid_workload_limit})
    for invalid_workload_limit in (0, 128, 255, True, "unexpected"):
        assert not accepts({**observation, "workload_limit": invalid_workload_limit})


def test_host_probe_failure_preserves_bounded_stderr_without_command_or_stdout():
    import subprocess

    checks = run_path(str(Path(__file__).resolve().parents[2] / "deploy/k3s/private/verify-worker-compute.py"))
    failure = checks["probe_failure"]
    diagnostic = "x" * 3000 + "\nAssertionError: fixture diagnostic"
    exc = subprocess.CalledProcessError(1, ["private-command"], output="private-output", stderr=diagnostic)
    result = failure("gvisor", "host-pids", exc)
    assert result == {
        "runtime": "gvisor", "resource": "host-pids", "error": "CalledProcessError",
        "passed": False, "returncode": 1, "stderr_tail": diagnostic[-2048:],
    }
    assert failure("runc", "cpu", exc) == {
        "runtime": "runc", "resource": "cpu", "error": "CalledProcessError", "passed": False,
    }
