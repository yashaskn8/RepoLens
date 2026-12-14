"""Challenge the ordinary scan and the independent obligations on receiver claims."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from app.services.causal_investigation import CausalInvestigation
from app.services.repository_chat import investigation_answer
from tests.test_receiver_contract import analyze, sample
from tests.test_verifier_rigor import _run_verifier


def scan(text):
    return scanner_candidates(python_correctness_findings("counter.py", ast.parse(text)),
                              scan_id=uuid4(), python_correctness=True)


def test_private_global_resolution_cannot_create_a_defect():
    # The call resolves to _Buffer__read, not the unrelated module function.
    text = sample("__read()") + "\ndef __read(): return 99\ndef _Buffer__read(): return 1\n"
    assert not analyze(text)
    assert not scan(text)


def test_contradictory_module_domain_prevents_unjustified_probe():
    text = '"""Indices start at one. Zero is reserved."""\n' + sample()
    assert not analyze(text)
    assert not scan(text)


def test_broken_primitive_cannot_confirm_correct_source(monkeypatch):
    # A repeated run with the same flawed execution kernel gives the same wrong answer.
    monkeypatch.setattr("app.agent_runtime.deepresolve_frames.max",
                        lambda *args: 42 if len(args) == 1 else max(*args), raising=False)
    assert not analyze(sample("max(self.cells)"))


@pytest.mark.parametrize(("op", "good"), [
    ("Minimum", "min(self.cells)"), ("Maximum", "max(self.cells)"), ("Sum", "sum(self.cells)"),
])
@pytest.mark.asyncio
async def test_ordinary_scan_rechecks_certificate_and_attested_bytes(tmp_path, op, good):
    bad = sample("read_cell(self.cells, start)").replace("Maximum value", op).replace(
        "self.cells[slot] = number", "self.cells[slot] = number + 7") + "\ndef read_cell(c, i): return c[i]\n"
    correct = sample(good).replace("Maximum value", op)
    assert not scan(correct)
    (candidate,) = scan(bad)
    assert candidate.detector_id == "DOCUMENTED_RANGE_REDUCTION"
    for text, tampered in ((bad, False), (correct, False), (bad, True)):
        (tmp_path / "counter.py").write_bytes(text.encode())
        claim = candidate.model_copy(deep=True)
        if tampered:
            claim.scanner_observation["certificate_sha256"] = "0" * 64
        result = await _run_verifier({"candidate_findings": [claim]}, str(tmp_path))
        assert bool(result["verified_findings"]) == (text == bad and not tampered)
        assert bool(result["rejected_findings"]) == (text != bad or tampered)


def test_an_unrelated_read_of_the_same_number_is_not_a_root_cause():
    bad = sample("2").replace("= number\n", "= number + 1\n").replace(
        "return 2", "unused = self.cells[start]\n        return 2")
    (claim,) = analyze(bad)
    report = CausalInvestigation(investigation_id="test", revision="a"*40,
                                 status=claim.state, hypotheses=[claim])
    assert claim.witness["certificate"]["reads"]
    assert "last write" not in investigation_answer(report, "cause")["markdown"].lower()
