"""Exact reuse must not turn incomplete analysis into a completed result."""

from types import SimpleNamespace

from app.schemas.static_finding import ScannerResult, ToolStatus
from app.services.scan_reuse import complete_scanner_observation, exact_reuse_eligible


def _scan(**overrides):
    return SimpleNamespace(model_metadata={
        "workflow_completion_status": "COMPLETED",
        "graph_complete": True,
        "complete_scanner_observation": "same",
        **overrides,
    })


def test_exact_reuse_requires_recorded_workflow_and_complete_matching_observations():
    assert exact_reuse_eligible(_scan(), _scan())
    assert not exact_reuse_eligible(_scan(workflow_completion_status="COMPLETED_UNCERTAIN"), _scan())
    assert not exact_reuse_eligible(_scan(workflow_completion_status=None), _scan())
    assert not exact_reuse_eligible(_scan(graph_complete=False), _scan())
    assert not exact_reuse_eligible(_scan(), _scan(graph_complete=False))
    assert not exact_reuse_eligible(_scan(), _scan(complete_scanner_observation="different"))
    assert not exact_reuse_eligible(_scan(complete_scanner_observation=None), _scan())


def test_complete_observation_rejects_unavailable_tools():
    a = ScannerResult(tool="a", status=ToolStatus.COMPLETED)
    b = ScannerResult(tool="b", status=ToolStatus.COMPLETED)
    assert complete_scanner_observation({"a": a, "b": b}) == complete_scanner_observation({"b": b, "a": a})
    assert complete_scanner_observation({"a": a, "b": b}) != complete_scanner_observation({"a": a})
    assert complete_scanner_observation({"a": ScannerResult(tool="a", status=ToolStatus.UNAVAILABLE)}) is None
    assert complete_scanner_observation({}) is None
