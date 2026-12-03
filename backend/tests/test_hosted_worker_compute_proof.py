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
