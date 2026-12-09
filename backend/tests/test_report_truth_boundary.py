"""Regression tests for evidence-backed reporting, not delivery policy."""
from types import SimpleNamespace

import pytest

from app.delivery.pr_body import generate_pr_body
from app.reporting.truth import is_machine_verified_patch


@pytest.mark.parametrize("status,verdict,report,expected", [
    ("APPROVED", None, None, False),
    ("APPROVED", "NEEDS_REVIEW", {"status": "PASSED"}, False),
    ("APPROVED", "PASSED", None, False),
    ("VERIFIED", "PASSED", {"status": "FAILED"}, False),
    ("REJECTED", "PASSED", {"status": "PASSED"}, False),
    ("APPROVED", "PASSED", {"status": "PASSED"}, True),
    ("VERIFIED", "PASSED", {"status": "PASSED"}, True),
])
def test_machine_verified_patch_requires_agreement(status, verdict, report, expected):
    patch = SimpleNamespace(status=status, machine_verdict=verdict, verification_report=report)
    assert is_machine_verified_patch(patch) is expected


def test_pr_body_never_defaults_to_success():
    finding = SimpleNamespace(title="Recorded observation", description="Review needed",
                              severity="INFO", category="quality", verification_verdict=None)
    patch = SimpleNamespace(explanation="Candidate", expected_behavior_change="Not measured",
                            files_modified=[], machine_verdict=None, status="APPROVED",
                            approved_by=None, verification_report=None)
    scan = SimpleNamespace(commit_hash="a" * 40)
    body = generate_pr_body(finding, patch, scan)
    assert "Verdict**: `UNRECORDED`" in body
    assert "Human Approval**: Not recorded" in body
    assert "Passing machine verification is not established" in body
    assert "Safety Guarantee" not in body
    assert "`CONFIRMED`" not in body and "`PASSED`" not in body
