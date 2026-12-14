"""Statement-level invariants are distinct from inferred requirements about outputs."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


def facts(text):
    return list(python_correctness_findings("example.py", ast.parse(text)))


def descent(step="depth + 2", stop="depth == 0", bound="ceiling + depth", before="trail.append(j)"):
    return f'''def collect(width: int, size: int) -> list[int]:
    """
    >>> collect(width=2, size=3)
    [1, 2]
    """
    trail: list[int] = []
    walk(1, size, width, trail)
    return trail

def walk(low: int, ceiling: int, depth: int, trail: list[int]) -> None:
    if {stop}:
        return
    for j in range(low, {bound}):
        {before}
        walk(j + 1, ceiling, {step}, trail)
        trail.pop()
'''


def test_inductive_recursion_witness_is_not_a_frame_limit():
    text = descent()
    (finding,) = facts(text)
    assert finding.evidence.start_line == 15
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    assert proof["entry"] == {"low": 1, "ceiling": 3, "depth": 2}
    assert proof["delta"] == {"low": 1, "ceiling": 0, "depth": 2}
    assert proof["range_width"] == [4, 1]
    assert proof["example"] == 3 and not proof["unsupported"]
    assert not analyze(text, stale=True)


@pytest.mark.parametrize("text", [
    descent(step="depth - 1"),
    descent(bound="ceiling + 30"),
    descent(bound="ceiling - depth"),
    descent(stop="depth >= 10"),
    descent(before="if j == 20: return"),
    descent(before="audit(trail)"),
    descent(step="depth * 2"),
    descent().replace("walk(1, size, width, trail)", "return []"),
    descent().replace("trail.pop()", "trail.pop()\n        range = 1"),
    descent().replace("width=2", "width=0"),
    "from itertools import unknown\n" + descent(),
    descent().replace("    trail: list", "    if width < 5: return []\n    trail: list"),
    descent().replace("if depth == 0:", "if depth == 0 or depth > 200:"),
    descent().replace("    if depth == 0:", "    if low == 10: return\n    if depth == 0:"),
    descent().replace("walk(j + 1", "walk(1 / 0"),
    descent().replace("    walk(1", "    try:\n        walk(1").replace(
        "    return trail", "    except RecursionError: pass\n    return trail"),
])
def test_no_recursion_claim_from_a_finite_prefix_or_unknown_guard(text):
    assert not facts(text)
    assert not analyze(text)


def counter(tail="cursor = cursor + 3", after="seen"):
    return f'''def collect(end: int) -> list[int]:
    """
    >>> collect(4)
    [0, 1, 2, 3]
    """
    seen = []
    for cursor in range(end):
        seen.append(cursor)
        {tail}
    return {after}
'''


def test_iteration_overwrites_the_computed_position():
    text = counter()
    (fact,) = facts(text)
    assert fact.evidence.start_line == 9
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    assert [proof[k] for k in ("current", "assigned", "next")] == [0, 3, 1]
    assert proof["loop"] == 7
    assert proof["compiler_rebind"] is True


@pytest.mark.parametrize("text", [
    counter("cursor += 1"),
    counter("cursor += 2\n        seen.append(cursor)"),
    counter("if cursor == 3: cursor += 2"),
    counter("cursor += 4\n        break"),
    counter("cursor += 2", "cursor"),
    counter("cursor = unknown(cursor)"),
    counter().replace("end: int", "range: int").replace("range(end)", "range(range)"),
    counter().replace("for cursor in range(end):", "cursor = 0\n    while cursor < end:"),
])
def test_live_or_unobserved_stores_are_not_confirmed(text):
    assert not facts(text)
    assert not analyze(text)


def divisor(guard="pass"):
    return f'''def reduce_pair(left: int, right: int) -> int:
    """Compute the greatest common divisor of two integers.
    >>> reduce_pair(8, 6)
    2
    >>> reduce_pair(7, 3)
    1
    """
    {guard}
    remainder = left % right
    while remainder:
        left, right = right, remainder
        remainder = left % right
    return right

def reference(u: int, v: int) -> int:
    """Return the greatest common divisor of two integers.
    >>> reference(8, 6)
    2
    >>> reference(7, 3)
    1
    """
    while v:
        u, v = v, u % v
    return u
'''


def test_zero_boundary_requires_agreement_of_two_execution_paths_and_an_integer_contract():
    text = divisor()
    (fact,) = facts(text)
    assert fact.evidence.start_line == 9
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    assert proof["inputs"] == [8, 0] and proof["operands"] == [8, 0]
    assert proof["contract"]["expected"] == 8
    assert proof["path_witness"]["code"] == "ZERO_DIVISOR"
    assert proof["path_witness"]["inputs"] == proof["inputs"]
    assert not analyze(text, stale=True)


@pytest.mark.parametrize("text", [
    divisor("if right == 0: return left"),
    divisor("if not right: raise ValueError"),
    divisor().replace("two integers", "two positive integers"),
    divisor().replace("two integers.", "two integers. The second must be nonzero."),
    divisor().replace("Return the", "For positive values return the"),
    divisor().replace("reference(8, 6)\n    2", "reference(8, 6)\n    6"),
    divisor().replace("left: int", "left: float"),
    divisor().split("def reference")[0],
    divisor().replace("left % right", "left % opaque(right)"),
    divisor().replace(">>> reference(7, 3)", ">>> reference(0, 0)"),
    divisor().replace("    while v:", "    if v == 0: return 99\n    while v:"),
    divisor().replace("    while v:", "    if not v: raise ValueError\n    while v:"),
    divisor().replace("    while v:", "    if not v: return opaque(u)\n    while v:"),
    divisor().replace("    return u", "    return u + 1"),
    "raise RuntimeError\n" + divisor(),
    divisor().replace("pass", "return right"),
    divisor() + "\nreduce_pair = reference\n",
    divisor().replace("remainder = left % right", "remainder = left % (right or 1)"),
])
def test_no_boundary_claim_on_missing_or_contradictory_contracts(text):
    assert not facts(text)
    assert not analyze(text)


@pytest.mark.asyncio
@pytest.mark.parametrize("text", [descent(), counter(), divisor()])
async def test_scan_rederives_claim_and_rejects_stale_or_corrupt_evidence(tmp_path, text):
    (candidate,) = scanner_candidates(facts(text), scan_id=uuid4(), python_correctness=True)
    for source, mutation, count in (
        (text, None, 1),
        (text + "\ndef added(): return 1\n", None, 0),
        (text, "corrupt", 0),
        (text, "description", 0),
        (text, "missing", 0),
    ):
        (tmp_path / "example.py").write_text(source, encoding="utf-8")
        claim = candidate.model_copy(deep=True)
        if mutation == "corrupt":
            claim.scanner_observation["certificate_sha256"] = "0" * 64
        if mutation == "description":
            claim.description = "Unsupported outcome"
        if mutation == "missing":
            claim.scanner_observation = None
        result = await _run_verifier({"candidate_findings": [claim]}, str(tmp_path))
        assert len(result["verified_findings"]) == count


def test_faulty_execution_kernel_cannot_assert_a_divisor_witness(monkeypatch):
    from app.agent_runtime import deepresolve_path_witness as paths

    original = paths.find_witness
    def corrupted(*args, **kwargs):
        result = original(*args, **kwargs)
        if result:
            result["inputs"] = [0, 0]
        return result

    monkeypatch.setattr(paths, "find_witness", corrupted)
    assert not facts(divisor())
