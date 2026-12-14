"""The routine must be reached through a real source call before admitting an overwritten update."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


def sample(update="position += 2", setup="steps = 7", call="values = sequence.emit()"):
    return f'''class Stepper:
    def __init__(self, stop: int):
        self.stop = stop

    def emit(self) -> list[int]:
        taken = []
        for position in range(self.stop):
            taken.append(position)
            {update}
        return taken

{setup}
sequence = Stepper(steps)
{call}
'''


def candidates(text):
    return scanner_candidates(python_correctness_findings("series.py", ast.parse(text)),
                              scan_id=uuid4(), python_correctness=True)


@pytest.mark.asyncio
async def test_source_call_without_example_markup_is_replayed_and_attested(tmp_path):
    text = sample()
    (candidate,) = candidates(text)
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    assert claim.location.start == 9
    assert proof["contract"]["example"] == 14 and proof["loop"] == 7
    assert proof["current"] == 0 and proof["assigned"] == 2 and proof["next"] == 1
    assert not proof["transformed"] and not proof["unsupported"]
    target = tmp_path / "series.py"
    for source, count in [(text, 1), (sample(setup="steps = 1"), 0)]:
        target.write_text(source, encoding="utf-8")
        result = await _run_verifier({"candidate_findings": [candidate.model_copy(deep=True)]}, str(tmp_path))
        assert len(result["verified_findings"]) == count


def test_free_function_direct_literal_call():
    text = '''def visit(end: int):
    seen = []
    for index in range(end):
        seen.append(index)
        if index != 1:
            index = index + 4
    return seen

visit(6)
'''
    (fact,) = candidates(text)
    assert fact.evidences[0].start_line == 6
    assert not candidates(text.replace('visit(6)', 'visit(1)'))


@pytest.mark.parametrize("text", [
    sample(update="position += 1"),
    sample(update="position += 2\n            if position > 0: break"),
    sample().replace("position += 2", "if position == 6: position += 2"),
    sample(update="position += 3\n            taken.append(position)"),
    sample(update="position += 3\n            return taken"),
    sample(setup="steps = 0"),
    sample(setup="steps = missing"),
    sample(setup="steps = [5, 6]"),
    sample(setup="steps = 9999999"),
    sample(setup="steps = 20.7"),
    sample(setup="steps = 1"),
    sample(setup="steps = unknown()"),
    sample(setup="range = 2\nsteps = 7"),
    sample(setup="steps = 7\nsteps = 0"),
    sample(setup="Stepper = None\nsteps = 7"),
    sample(setup="raise RuntimeError\nsteps = 7"),
    sample(call=""),
    sample(call="other.emit()"),
    sample(call="sequence = invalid()\nsequence.emit()"),
    sample(call="if False: sequence.emit()"),
    sample(call="sequence.emit(99)"),
    sample(call="values = sequence.emit(*dynamic)"),
    sample(setup="steps = 9\nsteps -= 8"),
    sample(setup="steps = 5\nStepper.emit = replaced"),
    sample().replace("def emit(self)", "async def emit(self)"),
    sample().replace("taken = []", "yield 42\n        taken = []"),
    sample().replace("position += 2", "position += 2\n            print(position)"),
    sample().replace("position += 2", "position += 2\n            other = position"),
    sample().replace("return taken", "return taken, position"),
    sample(call="invalid(sequence.emit())"),
    sample().replace("sequence = Stepper", "sequence = opaque"),
    sample().replace("    def emit", "    @property\n    def emit"),
])
def test_no_replay_on_unobserved_or_ambiguous_module_invocations(text):
    assert not candidates(text)
    assert not analyze(text)


def test_renamed_source_receiver_binds_constructor_kwargs_and_compares_both_traces():
    text = '''class Rotator:
    def __init__(self, label: str):
        self.data = label

    def inspect(self):
        offsets = []
        for idx in range(len(self.data)):
            offsets.append(idx)
            if self.data[idx] != self.data[0]:
                idx += 3
        return offsets

s = "qqqqqq"
instance = Rotator(label=s)
result = instance.inspect()
'''
    # A uniform replacement must not change equality between characters.
    assert not candidates(text)
    (claim,) = analyze(text.replace('qqqqqq', 'qzqqqq'))
    proof = claim.witness['certificate']
    assert proof['current'] == 1 and proof['assigned'] == 4 and proof['next'] == 2
    assert proof['kwargs'] == {'label': 'qzqqqq'}


def test_independent_compiler_check_is_required(monkeypatch):
    from app.agent_runtime import deepresolve_output
    monkeypatch.setattr(deepresolve_output, "_compiler_rebind", lambda *args: False)
    assert not candidates(sample())
    assert not analyze(sample())


def test_source_prefix_is_checked_even_with_an_unrelated_example():
    text = sample().replace("        taken = []", '        """>>> 1 + 1\n        2\n        """\n        taken = []')
    assert len(candidates(text)) == 1


def test_source_call_and_overwritten_update_are_both_cited():
    from app.services.causal_investigation import CausalInvestigation
    from app.services.repository_chat import investigation_answer

    (claim,) = analyze(sample())
    report = CausalInvestigation(investigation_id="loop", revision=claim.witness["certificate"]["revision"],
                                 status=claim.state, hypotheses=[claim])
    answer = investigation_answer(report, "verification")
    assert {7, 9, 14} <= {citation["start"] for citation in answer["citations"]}
    assert "before any read" in answer["markdown"]
    assert not analyze(sample(), stale=True)


def test_owned_reference_and_compiled_overwrite_agree():
    # Only this authored test fixture runs as Python. No scanned program is imported.
    def advance(stop):
        visited = []
        for cursor in range(stop):
            visited.append(cursor)
            cursor += 3
        return visited

    text = '''def advance(stop):
    visited = []
    for cursor in range(stop):
        visited.append(cursor)
        cursor += 3
    return visited
advance(8)
'''
    (claim,) = analyze(text)
    proof = claim.witness["certificate"]
    observed = advance(8)
    assert (proof["current"], proof["next"]) == tuple(observed[:2]) == (0, 1)
    assert proof["assigned"] == 3
    assert not candidates(text.replace("cursor += 3", "cursor += 1"))
