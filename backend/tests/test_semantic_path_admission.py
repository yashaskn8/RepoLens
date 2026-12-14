"""Documented calls must survive semantics-preserving edits, with no target execution."""
import ast
from textwrap import indent
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


def program(body="return 42 // (x - 7)", *, pre="", signature="(x)", call="adjust(7)", expected="0"):
    return f'{pre}def adjust{signature}:\n    """>>> {call}\n    {expected}\n    """\n{indent(body, "    ")}\n'


EXAMPLES = {
    "unchanged": program(),
    "imports": program(pre="import math\nfrom collections import deque\n"),
    "annotations": program(signature="(x: int) -> int"),
    "default": program("return 42 // (x - pivot)", signature="(x, pivot=7)"),
    "extra_parameters": program("return scale // (x - pivot)", signature="(x, pivot, scale)",
                                call="adjust(7, scale=42, pivot=7)"),
    "helper": program("return 42 // offset(x)", pre="def offset(v):\n    return v - 7\n\n"),
    "alias": program("data = [x]\nref = data\nref[0] -= 7\nreturn 42 // data[0]"),
    "control": program("if x < 0:\n    return unknown(x)\nreturn 42 // (x - 7)"),
    "unrelated": program(pre="def unrelated(y):\n    with y:\n        return y.read()\n\n"),
}


def candidates(text):
    return scanner_candidates(python_correctness_findings("module.py", ast.parse(text)),
                              scan_id=uuid4(), python_correctness=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("variant", EXAMPLES)
async def test_documented_path_survives_transformation(variant, tmp_path):
    text = EXAMPLES[variant]
    target = tmp_path / "module.py"
    target.write_text(text, encoding="utf-8")
    line = next(i for i, s in enumerate(text.splitlines(), 1) if "//" in s)
    found = candidates(text)
    assert len(found) == 1
    verified = await _run_verifier({"candidate_findings": found}, str(tmp_path))
    item, = verified["verified_findings"]
    assert item.evidences[0].start_line == line
    claim, = analyze(text)
    assert claim.location.start == line and claim.state == "VERIFIED_STATIC_DEFECT"
    proof = claim.witness["certificate"]
    assert proof["operands"] == [42, 0] and proof["unsupported"] == []
    assert proof["contract"]["expected"] == 0


def test_unguided_rare_argument_through_composed_calls():
    from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness

    text = """def translate(n):
    return n - 12
def distance(n):
    return translate(n) * 13 - 160329
def read(seq):
    return 42 // distance(seq)
"""
    witness = find_witness(text, 6)
    assert valid_witness(witness, 6, 6)
    assert witness["inputs"] == [12345]
    assert not candidates(text)  # no contract, so no verified result


@pytest.mark.parametrize("body, pre", [
    ("return ratio(x)", "def ratio(n):\n    return 42 // (n-7)\n"),
    ("a = [7]\nb = a\nclear(b)\nreturn 42 // a[0]", "def clear(cell):\n    cell[0] -= 7\n"),
    ("a = {3: 7}\nb = a\nb[3] -= 7\nreturn 42 // a[3]", ""),
    ("a = [10]\nalias = a\nalias[-1] -= 10\nreturn 42 // a[0]", ""),
    ("for i in range(3):\n    for j in range(2):\n        x -= 1\nreturn 42 // (x-1)", ""),
    ("return 42 // countdown(x)", "def countdown(x):\n    if x > 0:\n        return countdown(x-1)\n    return x\n"),
    ("return 42 // (x - 7)\nlogging.info(x)", "import logging\n"),
    ("v = amount(1)\nw = amount(x)\nreturn 42 // (w-v-6)", "def amount(z):\n    return z+1\n"),
])
def test_context_sensitive_primitive_calls(body, pre):
    text = program(body, pre=pre)
    finding, = candidates(text)
    claim, = analyze(text)
    assert finding.evidences[0].start_line == claim.location.start
    proof = claim.witness["certificate"]
    assert proof["operands"] == [42, 0] and proof["unsupported"] == []


@pytest.mark.parametrize("body, pre", [
    ("return 42 // (x-7)", "from unknown import *\n"),
    ("return 42 // (x-7)", "adjust = 7\n"),
    ("return 42 // (x-7)", "def sibling(x=opaque()):\n    return x\n"),
    ("return 42 // (x-7)", "@wrapper\n"),
    ("if x == 7:\n    return 0\nreturn 42 // (x-7)", ""),
    ("if x == 7:\n    unknown(x)\nreturn 42 // (x-7)", ""),
    ("result = unknown(42 // (x-7))\nreturn result", ""),
    ("return 42 // call(x)", "def call(v):\n    return v-7\ncall = other\n"),
    ("call = 2\nreturn 42 // call(x)", "def call(v):\n    return v-7\n"),
    ("box = [x]\nother = box\nother = [12]\nother[0] = 0\nreturn 42 // box[0]", ""),
    ("box = [x]\nalias = box\nalias[0] = 0\nbox[0] = 2\nreturn 42 // alias[0]", ""),
    ("if x:\n    return 0\nelse:\n    return 42 // (x-x)", ""),
    ("a = unmodeled(x)\nreturn 42 // (x-7)", ""),
    ("return 42 // (x-7)\nbreak", ""),
    ("return 42 // (x-7)\nyield x", ""),
    ("try:\n    return 42 // (x-7)\nfinally:\n    return 2", ""),
    ("try:\n    return 42 // (x-7)\nexcept ArithmeticError:\n    return 0", ""),
    ("return helper(x)", "def helper(v):\n    return helper(rewrite(v))\n"),
])
def test_unreachable_ambiguous_or_invalid_never_confirm(body, pre):
    text = program(body, pre=pre)
    assert not candidates(text)
    assert not analyze(text)


def test_unconditional_self_recursion_is_an_independent_defect():
    text = program("return helper(x)", pre="def helper(v):\n    return helper(v)\n")
    finding, = candidates(text)
    assert finding.detector_id == "UNBOUNDED_RECURSIVE_PATH"
    claim, = analyze(text)
    assert claim.location.start == 2


def test_normalized_argument_conflict_disallows_confirmation():
    text = program(signature="(x, y=9)", expected="0\n    >>> adjust(x=7, y=9)\n    4")
    assert not candidates(text)
    assert not analyze(text)


@pytest.mark.asyncio
async def test_tampered_path_digest_and_changed_helper_are_rejected(tmp_path):
    text = EXAMPLES["helper"]
    file = tmp_path / "module.py"
    file.write_text(text, encoding="utf8")
    item, = candidates(text)
    bad = item.model_copy(deep=True)
    bad.scanner_observation["certificate_sha256"] = "0" * 64
    result = await _run_verifier({"candidate_findings": [bad]}, str(tmp_path))
    assert not result["verified_findings"]
    file.write_text(text.replace("v - 7", "v + 7"), encoding="utf8")
    result = await _run_verifier({"candidate_findings": [item]}, str(tmp_path))
    assert not result["verified_findings"]


@pytest.mark.asyncio
@pytest.mark.parametrize("pre, body, helper, location", [
    ("from math_ops import offset as dist", "return 42 // dist(x)",
     "def offset(n):\n    return n-7\n", ("api.py", 6)),
    ("import math_ops as denominators", "return denominators.ratio(x)",
     "def ratio(n):\n    return 42 // offset(n)\ndef offset(k):\n    return k-7\n", ("math_ops.py", 2)),
    ("from math_ops import drain", "cells=[x]\ndrain(cells)\nreturn 42 // cells[0]",
     "def drain(v):\n    v[0] -= 7\n", ("api.py", 8)),
])
async def test_interfile_call_is_bound_to_both_sources(tmp_path, pre, body, helper, location):
    from tests.test_coroutine_contracts import scan

    entry = program(body, pre=pre + "\n")
    _, (finding,) = scan(tmp_path, {"api.py": entry, "math_ops.py": helper})
    primary = finding.evidences[0]
    assert (primary.file_path, primary.start_line) == location
    # Publication canonicalizes duplicate locators and rejects lost evidence.
    assert len({(e.file_path, e.start_line, e.end_line) for e in finding.evidences}) == len(finding.evidences)
    assert {e.file_path for e in finding.evidences} == {"api.py", "math_ops.py"}
    result = await _run_verifier({"candidate_findings": [finding]}, str(tmp_path))
    assert len(result["verified_findings"]) == 1

    for kind in ("digest", "missing", "line", "stale"):
        forged = finding.model_copy(deep=True)
        if kind == "digest":
            forged.scanner_observation["certificate_sha256"] = "0" * 64
        elif kind == "missing":
            forged.evidences.pop()
        elif kind == "line":
            forged.evidences[1].start_line += 1
        else:
            (tmp_path / "math_ops.py").write_bytes((helper + "# changed\n").encode())
        rejected = await _run_verifier({"candidate_findings": [forged]}, str(tmp_path))
        assert not rejected["verified_findings"]
    _, repaired = scan(tmp_path, {"api.py": entry, "math_ops.py": helper.replace("7", "6")})
    assert not repaired


@pytest.mark.parametrize("pre, body, helper", [
    ("from math_ops import offset", "return 42 // offset(x)", "def offset(n):\n    return n-6\n"),
    ("from math_ops import offset", "offset = opaque\nreturn 42 // offset(x)", "def offset(n):\n    return n-7\n"),
    ("import math_ops", "math_ops = other\nreturn 42 // math_ops.offset(x)", "def offset(n):\n    return n-7\n"),
    ("from math_ops import offset", "return 42 // offset(x)", "def offset(n):\n    return n-7\noffset = 1\n"),
    ("from math_ops import offset", "return 42 // offset(x)", "def offset(n):\n    return n-7\nif broken:\n    raise ValueError()\n"),
    ("from math_ops import offset", "return 42 // offset(x)", "def offset(n):\n    return n-7\n    break\n"),
    ("from math_ops import offset\ndef adjust2(n):\n    return n-7", "return 42 // offset(x)",
     "def offset(n):\n    return adjust2(n)\n"),
    ("from math_ops import offset", "return 42 // offset(x)", "from api import adjust\ndef offset(n):\n    return n-7\n"),
])
def test_interfile_unresolved_graphs_never_authorize_a_result(tmp_path, pre, body, helper):
    from tests.test_coroutine_contracts import scan

    entry = program(body, pre=pre + "\n")
    _, items = scan(tmp_path, {"api.py": entry, "math_ops.py": helper})
    assert not items


def test_resolution_rejects_package_file_ambiguity(tmp_path):
    from tests.test_coroutine_contracts import scan

    (tmp_path / "math_ops").mkdir()
    entry = program("return 42 // offset(x)", pre="from math_ops import offset\n")
    _, items = scan(tmp_path, {"api.py": entry, "math_ops.py": "def offset(n):\n    return n-7\n",
                               "math_ops/__init__.py": "def offset(n):\n    return 1\n"})
    assert not items


@pytest.mark.parametrize("shadowed", ["len", "range"])
def test_dependency_does_not_inherit_caller_builtins(tmp_path, shadowed):
    from tests.test_coroutine_contracts import scan

    expr = "len([x])-1" if shadowed == "len" else "len(range(2))-2"
    dep = f"{shadowed} = 8\ndef offset(x):\n    return {expr}\n"
    entry = program("return 42 // offset(x)", pre="from math_ops import offset\n")
    _, found = scan(tmp_path, {"api.py": entry, "math_ops.py": dep})
    assert not found


@pytest.mark.parametrize("signature, call", [
    ("(x: int, /, *, pivot: int=-17)", "adjust(-17)"),
    ("(x, /, *, pivot)", "adjust(-7, pivot=-7)"),
    ("(x=+17, /, *, pivot=+17)", "adjust()"),
    ("(*, x=3, pivot)", "adjust(pivot=3)"),
])
def test_argument_kinds_keep_their_public_binding(signature, call):
    text = program("return 30 // (x - pivot)", signature=signature, call=call)
    item, = candidates(text)
    proof, = analyze(text)
    assert proof.location.start == item.evidences[0].start_line
    cert = proof.witness["certificate"]
    assert cert["initial_state"]["x"] == cert["initial_state"]["pivot"]
    assert cert["operands"] == [30, 0]


@pytest.mark.parametrize("parameters, call", [
    ("x, /, *, k=-7", "f(x=-7)"),
    ("x, /, *, k", "f(-7)"),
    ("x, /, *, k=-7", "f(-7, -7)"),
    ("x, k=-7", "f(-7, 1, k=-7)"),
    ("x, *, k=compute()", "f(-7)"),
    ("x, *, k=-True", "f(-1)"),
    ("x, *, k=-7", "f(-7, k=0)"),
])
def test_bad_binding_cannot_authorize_either_entry_or_callee(parameters, call):
    standalone = program("return 30 // (x - k)", signature=f"({parameters})", call=call.replace("f(", "adjust("))
    via_helper = program("return " + call, pre=f"def f({parameters}):\n    return 30 // (x-k)\n")
    for text in standalone, via_helper:
        assert not candidates(text)
        assert not analyze(text)


def test_helper_retains_independent_positional_and_keyword_binding():
    pre = "def f(x, /, *, k=-7):\n    return x - k\n"
    text = program("return 30 // f(-x)", pre=pre)
    assert len(candidates(text)) == 1
    assert len(analyze(text)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("rule", ["UNRECOGNIZED_CASE", "BROAD_EXCEPTION_SWALLOW", "MUTABLE_DEFAULT_MUTATION"])
async def test_replay_cannot_be_relabeled_as_a_different_fact(rule, tmp_path):
    source = EXAMPLES["alias"]
    (tmp_path / "module.py").write_bytes(source.encode())
    claim, = candidates(source)
    claim.rule_id = claim.detector_id = rule
    result = await _run_verifier({"candidate_findings": [claim]}, str(tmp_path))
    assert not result["verified_findings"]


def test_incompatible_documented_domain_abstains():
    text = program().replace('""">>>', '"""Only inputs greater than ten are valid.\n    >>>')
    assert not candidates(text)
    assert not analyze(text)
