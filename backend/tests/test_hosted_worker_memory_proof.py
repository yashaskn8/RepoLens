"""Validate classification of bounded, synthetic K3s memory observations."""

from copy import deepcopy
from pathlib import Path
from runpy import run_path

import pytest


@pytest.fixture(scope="module")
def accepts():
    root = Path(__file__).resolve().parents[2]
    return run_path(str(root / "deploy/k3s/private/verify-worker-egress.py"))["memory_acceptance"]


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
        "host_samples": {"terminal": {"pod": {"memory.events": {"oom_kill": 1}}}},
    }


def test_memory_proof_requires_actual_host_oom(accepts, oom_result):
    assert accepts(oom_result)
    missing_host_event = deepcopy(oom_result)
    missing_host_event["host_samples"]["terminal"]["pod"]["memory.events"]["oom_kill"] = 0
    assert not accepts(missing_host_event)
    assert not accepts({**oom_result, "reason": "DeadlineExceeded"})
    assert not accepts({**oom_result, "restarts": 1})


def test_successfully_exceeding_memory_budget_never_qualifies(accepts, oom_result):
    completed = {
        **oom_result,
        "phase": "Succeeded",
        "reason": "Completed",
        "exit_code": 0,
        "markers": [*oom_result["markers"], {"stage": "readback-complete", "bytes": 96 * 1024 * 1024}],
    }
    assert not accepts(completed)
    assert accepts({**completed, "limit_mib": 192})
    assert not accepts({**completed, "limit_mib": 192, "markers": completed["markers"][:1]})
