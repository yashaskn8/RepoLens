"""A horizontal shift preserves a constant interpolant. It does not guarantee an algorithm succeeds."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


def fixture(guard="", divisor="grid[0][0]"):
    return f'''def fit(samples: list[list[int]]) -> str:
    """Fit a polynomial through integer points [x, y] with distinct x values.
    >>> fit([[4, 7], [9, 7]])
    'f(x)=x^1*0+x^0*7'
    >>> fit([[4, 8], [9, 18]])
    'f(x)=x^1*2+x^0*0'
    """
    if len(samples) != 2 or samples[0][0] == samples[1][0]:
        raise ValueError
    grid = [[x, 1] for x, y in samples]
    {guard or "pass"}
    scale = grid[1][0] / {divisor}
    intercept = (samples[1][1] - scale * samples[0][1]) / (1 - scale)
    slope = (samples[0][1] - intercept) / samples[0][0]
    return f"f(x)=x^1*{{slope:g}}+x^0*{{intercept:g}}"
'''


def candidates(text):
    return scanner_candidates(python_correctness_findings("points.py", ast.parse(text)),
                              scan_id=uuid4(), python_correctness=True)


@pytest.mark.asyncio
async def test_translated_points_prove_a_reachable_failure_in_both_paths(tmp_path):
    text = fixture()
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    assert proof["inputs"] == [[0, 7], [5, 7]]
    assert proof["operands"] == [5, 0] and proof["line"] == 12
    assert proof["uncaught"] == "ZeroDivisionError" and not proof["unsupported"]
    assert proof["nonzero_control"] == [9, 4]
    assert not analyze(text, stale=True)
    (candidate,) = candidates(text)
    (tmp_path / "points.py").write_text(text, encoding="utf-8")
    ok = await _run_verifier({"candidate_findings": [candidate.model_copy(deep=True)]}, str(tmp_path))
    assert len(ok["verified_findings"]) == 1
    candidate.scanner_observation["certificate_sha256"] = "0" * 64
    forged = await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path))
    assert not forged["verified_findings"]


@pytest.mark.parametrize("text", [
    fixture("if grid[0][0] == 0: return 'constant'"),
    fixture(divisor="grid[1][0] - grid[0][0]"),
    fixture("if not samples[0][0]: raise ValueError"),
    fixture("hook(samples)"),
    fixture().replace("integer points", "positive integer points"),
    fixture().replace("distinct x values.", "distinct x values. Zero is reserved."),
    fixture().replace("x^0*7", "x^0*8"),
    fixture().replace("9, 7", "4, 7"),
    fixture().replace("grid = ", "grid = missing or "),
    fixture().replace("scale = ", "return 'ok'\n    scale = "),
    fixture().replace("    scale = ", "    try:\n        scale = ").replace(
        "    intercept =", "    except ZeroDivisionError: return 'constant'\n    intercept ="),
    fixture().replace("distinct x values.", "x > y."),
    fixture().replace("samples: list[list[int]]", "samples"),
])
def test_no_confirmation_without_contract_and_unhandled_failure(text):
    assert not analyze(text)
    assert not candidates(text)


def test_independent_coefficient_order_and_increasing_powers():
    text = fixture().replace("x^1*0+x^0*7", "7").replace("x^1*2+x^0*0", "2*x")
    text = text.replace("[x, 1]", "[1, x]").replace("grid[1][0]", "grid[1][1]").replace("grid[0][0]", "grid[0][1]")
    (claim,) = analyze(text)
    assert claim.witness["certificate"]["cells"] == [[1, 1], [0, 1]]
    assert len(candidates(text)) == 1
