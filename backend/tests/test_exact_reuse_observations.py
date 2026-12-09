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


def test_partial_scanner_diagnostic_cannot_enter_exact_reuse():
    result = ScannerResult(tool="a", status=ToolStatus.COMPLETED, error_message="Partial coverage")
    assert complete_scanner_observation({"a": result}) is None
    assert complete_scanner_observation({"different": ScannerResult(tool="a", status=ToolStatus.COMPLETED)}) is None


def test_unresolved_or_excluded_claims_prevent_exact_reuse():
    assert not exact_reuse_eligible(_scan(unresolved_verification={"count": 1, "observations": []}), _scan())
    assert not exact_reuse_eligible(_scan(verification_summary={"excluded_noncanonical_findings": 1}), _scan())
    assert not exact_reuse_eligible(_scan(unresolved_verification={"count": 0, "truncated": True}), _scan())
    assert exact_reuse_eligible(_scan(unresolved_verification={"count": 0, "observations": [], "truncated": False},
                                    verification_summary={"excluded_noncanonical_findings": 0}), _scan())


def test_exact_reuse_requires_recorded_finding_inventory(monkeypatch):
    from app.services import scan_reuse
    monkeypatch.setattr(scan_reuse, "is_canonical_confirmed_finding", lambda *args, **kwargs: True)
    scan = _scan(verification_summary={"canonical_confirmed_findings": 2})
    scan.commit_hash = "a" * 40
    scan.findings = [object()]
    assert not scan_reuse._exact_finding_inventory_complete(scan)
    scan.findings.append(object())
    assert scan_reuse._exact_finding_inventory_complete(scan)
