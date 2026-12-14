"""Tests for deterministic minimal causal remediation briefs and correction verification."""

from __future__ import annotations

from app.graph.builder import build_repository_graph
from app.ingestion.manifest import build_manifest
from app.services.minimal_remediation import build_minimal_remediation, verify_minimal_correction


def test_minimal_remediation_brief_includes_why_where_when_what_how_and_graph_callers(tmp_path):
    (tmp_path / "fmt.py").write_text(
        'def metric(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n',
        encoding="utf-8",
    )
    (tmp_path / "caller.py").write_text(
        "from fmt import metric\n"
        "def render(v: float) -> str:\n"
        "    return metric(v, 1)\n",
        encoding="utf-8",
    )
    manifest = build_manifest(str(tmp_path), "https://github.com/example/rem.git", "a" * 40)
    graph = build_repository_graph(manifest)

    brief = build_minimal_remediation(
        code="NEGATIVE_FORMAT_PRECISION",
        state="VERIFIED_STATIC_DEFECT",
        path="fmt.py",
        line=10,
        function="metric",
        condition="Precision evaluates to -2, raising ValueError.",
        dependency_lines=[2, 10],
        witness={"certificate": {"inputs": {"value": 1, "precision": 1}, "precision": -2}},
        repository_graph=graph,
    )
    assert brief.status == "SOUND_MINIMAL_REMEDIATION"
    assert brief.llm_used is False
    assert "non-negative integer" in brief.why
    assert brief.where["fault_line"] == 10
    assert brief.where["affected_caller_count"] >= 1
    assert "{'value': 1, 'precision': 1}" in brief.when
    assert "max(0, expr)" in brief.what["guidance"]
    assert any("caller.py" in step for step in brief.how_to_verify)
    assert brief.uncertainty_reasons == []


def test_conditional_finding_reports_uncertainty_instead_of_inventing_fix():
    brief = build_minimal_remediation(
        code="ZERO_DIVISOR",
        state="CONDITIONAL",
        path="calc.py",
        line=4,
        function="div",
        condition="Divisor could be zero if caller passes 0.",
        dependency_lines=[1, 4],
    )
    assert brief.status == "UNCERTAIN_REMEDIATION_SCOPE"
    assert brief.what["scope_kind"] == "INVESTIGATION_REQUIRED"
    assert brief.uncertainty_reasons
    assert brief.llm_used is False


def test_verify_minimal_correction_passes_minimal_fix_and_rejects_broken_or_regressive_patch():
    buggy = (
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n'
    )
    good_fix = buggy.replace("(precision - 3)", "max(0, precision - 3)")
    v_good = verify_minimal_correction(buggy, good_fix, path="fmt.py", expected_code="NEGATIVE_FORMAT_PRECISION")
    assert v_good.verified is True
    assert v_good.defect_eliminated is True
    assert v_good.disproval_established is True
    assert v_good.introduced_regressions == []
    assert v_good.changed_lines == 2

    # Unfixed patch still fails
    v_unfixed = verify_minimal_correction(buggy, buggy, path="fmt.py", expected_code="NEGATIVE_FORMAT_PRECISION")
    assert v_unfixed.verified is False
    assert v_unfixed.defect_eliminated is False

    # Regressive patch that fixes precision but introduces contradictory branch guard MUST be rejected!
    regressive_fix = (
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    if precision > 10 and precision < 5:\n'
        '        return "dead"\n'
        '    return format(value, ".%if" % max(0, precision - 3))\n'
    )
    v_reg = verify_minimal_correction(buggy, regressive_fix, path="fmt.py", expected_code="NEGATIVE_FORMAT_PRECISION")
    assert v_reg.verified is False
    assert v_reg.defect_eliminated is True
    assert "CONTRADICTORY_BRANCH_GUARD@fmt" in v_reg.introduced_regressions
