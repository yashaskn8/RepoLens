"""Language-level protocol obligations. Repository text is never executed."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from app.ingestion.manifest import build_manifest
from app.patching.model_free import build_model_free_patch
from app.patching.verification import replay_python_target
from app.planning.model_free import build_model_free_plan
from app.remediation.capability import remediation_capability
from app.schemas.enums import VerificationVerdict
from tests.test_verifier_rigor import _run_verifier

ITERATOR = """class Rows:
    async def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration
"""


def candidates(text):
    raw = python_correctness_findings("rows.py", ast.parse(text))
    return scanner_candidates(raw, scan_id=uuid4(), python_correctness=True)


@pytest.mark.parametrize("method", ["__aiter__", "__iter__", "__len__", "__init__"])
def test_protocol_result_is_a_coroutine_even_when_the_body_returns_a_valid_value(method):
    (item,) = candidates(ITERATOR.replace("__aiter__", method))
    assert item.evidences[0].start_line == 2
    assert method in item.description


@pytest.mark.parametrize("source", [
    ITERATOR.replace("async def __aiter__", "def __aiter__"),
    ITERATOR.replace("return self", "yield 1"),
    ITERATOR.replace("return self", "if False: yield 1"),
    ITERATOR.replace("return self", "return self\n        yield 2"),  # illegal async generator
    ITERATOR.replace("async def __aiter__", "@wrap\n    async def __aiter__"),
    ITERATOR.replace("class Rows:", "class Rows(metaclass=Meta):"),
    "@wrap\n" + ITERATOR,
    ITERATOR + "    __aiter__ = wrap(__aiter__)\n",
    ITERATOR + "Rows.__aiter__ = something\n",
    ITERATOR + "setattr(Rows, '__aiter__', something)\n",
    ITERATOR.replace("self):", "self, required):"),
    ITERATOR.replace("__aiter__", "__aenter__"),
    ITERATOR.replace("return self", "break"),
    "raise SystemExit\n" + ITERATOR,
])
def test_unsupported_dispatch_invalid_modules_and_valid_generators_abstain(source):
    assert not candidates(source)


def test_class_binding_supersedes_earlier_star_import_only():
    assert len(candidates("from api import *\n" + ITERATOR)) == 1
    assert not candidates(ITERATOR + "from api import *\n")


@pytest.mark.asyncio
async def test_verifier_uses_attested_compiler_result_even_if_detector_misclassifies(tmp_path, monkeypatch):
    (candidate,) = candidates(ITERATOR)
    # Fault injection simulates a detector with the same mistake during a second AST pass.
    monkeypatch.setattr("app.analysis.python_correctness._contains_own_yield", lambda _: False)
    for text in [ITERATOR.replace("return self", "yield 1"), ITERATOR]:
        (tmp_path / "rows.py").write_bytes(text.encode())
        item = candidate.model_copy(deep=True)
        if text == ITERATOR:
            item.description = "A fabricated claim"
        result = await _run_verifier({"candidate_findings": [item]}, str(tmp_path))
        assert not result["verified_findings"]
        assert result["rejected_findings"]


@pytest.mark.asyncio
async def test_canonical_iterator_repair_only_for_identity_and_valid_next(tmp_path):
    for text in (ITERATOR, ITERATOR.replace("return self", "return await make()"),
                 ITERATOR.replace("__anext__", "fetch"),
                 ITERATOR.replace("raise StopAsyncIteration", "yield 2"),
                 ITERATOR + "async def caller(xs): return await xs.__aiter__()\n"):
        (tmp_path / "rows.py").write_bytes(text.encode())
        (item,) = candidates(text)
        state = {"candidate_findings": [item], "commit_hash": "b" * 40}
        result = await _run_verifier(state, str(tmp_path))
        (finding,) = result["verified_findings"]
        assert finding.verification_verdict == VerificationVerdict.CONFIRMED
        manifest = build_manifest(str(tmp_path), repository_url="https://example.invalid/rows",
                                  commit_hash=state["commit_hash"])
        plan = build_model_free_plan(finding, manifest=manifest)
        assert remediation_capability(finding, mode="DETERMINISTIC")["patch"] == (text == ITERATOR)
        if text != ITERATOR:
            with pytest.raises(ValueError, match="No supported"):
                build_model_free_patch(finding, plan, {"rows.py": text}, manifest)
            continue
        proposal = build_model_free_patch(finding, plan, {"rows.py": text}, manifest)
        assert proposal.validation_report.is_valid
        assert "+    def __aiter__(self):" in proposal.unified_diff
        assert proposal.model_metadata is None
        fixed = text.replace("async def __aiter__", "def __aiter__")
        assert replay_python_target(finding, manifest, str(tmp_path), {"rows.py": fixed})
        for wrong in ("", fixed.replace("return self", "return 0"), fixed + "unrelated = True\n"):
            assert not replay_python_target(finding, manifest, str(tmp_path), {"rows.py": wrong})
