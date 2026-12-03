"""Validate classification of bounded, synthetic K3s memory observations."""

from copy import deepcopy
from pathlib import Path
from runpy import run_path

import pytest


@pytest.fixture(scope="module")
def probe():
    root = Path(__file__).resolve().parents[2]
    return run_path(str(root / "deploy/k3s/private/verify-worker-egress.py"))


@pytest.fixture(scope="module")
def accepts(probe):
    return probe["memory_acceptance"]


@pytest.fixture
def oom_result():
    return {
        "touched_target_mib": 96,
        "limit_mib": 64,
        "phase": "Failed",
        "reason": "OOMKilled",
        "exit_code": 137,
        "restarts": 0,
        "markers": [{"stage": "allocation-started"}],
        "host_samples": {
            "before": {"pod": {"memory.max": 64 * 1024 * 1024, "memory.swap.current": 0}},
            "terminal": {"pod": {"memory.events": {"oom_kill": 1}}},
        },
        "kernel_memcg_oom": [],
    }


def test_memory_proof_requires_actual_host_oom(accepts, oom_result):
    assert accepts(oom_result)
    missing_host_event = deepcopy(oom_result)
    missing_host_event["host_samples"]["terminal"]["pod"]["memory.events"]["oom_kill"] = 0
    assert not accepts(missing_host_event)
    assert not accepts({**oom_result, "reason": "DeadlineExceeded"})
    assert not accepts({**oom_result, "restarts": 1})


def test_memory_proof_retains_exact_kernel_event_after_pod_cleanup(accepts, oom_result, probe):
    path = "kubepods.slice/probe.slice"
    other = f"{path}-different/id.scope"
    pod_task = f"{path}/id.scope"

    def record(constraint, limit, task):
        return f"oom-kill:constraint={constraint},oom_memcg=/{limit},task_memcg=/{task},task=probe,pid=123"

    matching = record("CONSTRAINT_MEMCG", path, pod_task)
    log = "\n".join([record("CONSTRAINT_NONE", path, pod_task), record("CONSTRAINT_MEMCG", other, pod_task),
                     record("CONSTRAINT_MEMCG", path, other), matching])
    events = probe["pod_kernel_oom_events"](log, path)
    assert events == [{"limit_cgroup": f"/{path}", "task_cgroup": f"/{pod_task}"}]
    result = deepcopy(oom_result)
    result["host_samples"]["terminal"] = {}
    assert not accepts(result)
    assert accepts({**result, "kernel_memcg_oom": events})


def test_swap_use_and_wrong_effective_limit_never_qualify(accepts, oom_result):
    sample = oom_result["host_samples"]["before"]["pod"]
    sample["memory.swap.current"] = 4096
    assert not accepts(oom_result)
    sample["memory.swap.current"] = 0
    sample["memory.max"] = "max"
    assert not accepts(oom_result)


def test_successfully_exceeding_memory_budget_never_qualifies(accepts, oom_result):
    completed = {
        **oom_result,
        "phase": "Succeeded",
        "reason": "Completed",
        "exit_code": 0,
        "markers": [*oom_result["markers"], {"stage": "readback-complete", "bytes": 96 * 1024 * 1024}],
    }
    assert not accepts(completed)
    completed["host_samples"]["before"]["pod"]["memory.max"] = 192 * 1024 * 1024
    completed["host_samples"]["at_readback"] = {"pod": {"memory.swap.current": 0}}
    assert accepts({**completed, "limit_mib": 192})
    assert not accepts({**completed, "limit_mib": 192, "markers": completed["markers"][:1]})


@pytest.mark.parametrize(
    ("baseline_bytes", "payload_mib"),
    [(9_560_064, 46), (32_104_448, 25), (40_566_784, 17)],
)
def test_near_limit_payload_uses_same_pod_headroom(probe, baseline_bytes, payload_mib):
    mib = 1024 * 1024
    budget = probe["near_limit_target"]({"memory.current": baseline_bytes, "memory.max": 64 * mib}, 64)
    assert budget == payload_mib
    assert 8 * mib <= 64 * mib - baseline_bytes - budget * mib < 9 * mib


@pytest.mark.parametrize(
    "sample",
    [
        {"memory.current": 49 * 1024 * 1024, "memory.max": 64 * 1024 * 1024},
        {"memory.current": 1, "memory.max": "max"},
        {"memory.max": 64 * 1024 * 1024},
    ],
)
def test_near_limit_target_rejects_unusable_host_accounting(probe, sample):
    with pytest.raises(ValueError):
        probe["near_limit_target"](sample, 64)


def test_calibrated_positive_requires_measured_pressure_and_never_accepts_oom(accepts, oom_result):
    mib = 1024 * 1024
    result = {
        **oom_result,
        "calibrated": True,
        "touched_target_mib": 17,
        "phase": "Succeeded",
        "reason": "Completed",
        "exit_code": 0,
        "markers": [
            {"stage": "baseline-ready"},
            {"stage": "allocation-started"},
            {"stage": "readback-complete", "bytes": 17 * mib},
        ],
        "host_samples": {
            "before": {"pod": {"memory.max": 64 * mib, "memory.current": 40_566_784, "memory.swap.current": 0}},
            "at_readback": {"pod": {"memory.current": 57 * mib, "memory.swap.current": 0}},
        },
    }
    assert accepts(result)
    assert not accepts({**result, "touched_target_mib": 16})
    assert not accepts({**result, "markers": result["markers"][1:]})
    assert not accepts({**result, "phase": "Failed", "reason": "OOMKilled", "exit_code": 137})
    result["host_samples"]["at_readback"]["pod"]["memory.current"] = 51 * mib
    assert not accepts(result)
