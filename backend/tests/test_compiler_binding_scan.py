"""Check the scan, independent compiler diagnostic, and the exact repair boundary."""
import ast
import hashlib
import json
from types import SimpleNamespace

import pytest

from app.patching.model_free import build_model_free_patch
from app.agent_runtime.deepresolve_output import binding_diagnostic, duplicate_binding
from app.agent_runtime.deepresolve_source_proof import build_proof, digest
from app.patching.verification import replay_python_target
from app.planning.model_free import build_model_free_plan
from app.remediation.capability import remediation_capability
from app.services.causal_investigation import CausalInvestigation, _analyze_file
from app.services.source_review import SourceReference
from tests.test_coroutine_contracts import scan
from tests.test_verifier_rigor import _run_verifier


HEADER = "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n"
RULE = "PYTHON_DUPLICATE_BINDING"


def test_non_ascii_prefix_does_not_shift_compiler_byte_column():
    text = "notify('λ', retries=1, retries=1)\n"
    *binding, column = duplicate_binding(ast.walk(ast.parse(text)))
    assert column == text.encode().rindex(b"retries")
    assert binding_diagnostic(text, (*binding, column))
    assert not binding_diagnostic(text, (*binding, column - 1))


@pytest.mark.parametrize("prefix,admitted", [("", True), ("return\n", False), ("# coding: latin-1\n", False)])
def test_saved_binding_explanation_requires_same_compiler_error(prefix, admitted):
    snippet = "send(id=8, id=9)"
    source = (prefix + snippet + "\n").encode()
    line = len(source.splitlines())
    revision = "d" * 40
    notes = dict(schema_version="repository-evidence/1.0", commit_sha=revision, file_path="client.py",
                 start_line=line, end_line=line, file_sha256=digest(source), snippet_sha256=digest(snippet.encode()))
    evidence = SimpleNamespace(id="e", context_notes=json.dumps(notes), file_path="client.py", start_line=line,
                               end_line=line, code_snippet=snippet)
    proof = build_proof(source, evidence, revision=revision, detector_kind="static_scanner",
                        source_tool="repolens-python-correctness", detector_id=RULE)
    assert bool(proof and proof["replay_rule"] == RULE) == admitted


@pytest.mark.parametrize("text,expected", [
    (HEADER + "configure(active=True, active=True)\n", True),
    ("# coding=UTF-8\ndef read(item, /, *, item): pass\n", True),
    ("# coding: latin-1\nconfigure(active=True, active=True)\n", False),
    ("# coding: utf-8-sig\nconfigure(active=True, active=True)\n", False),
    (HEADER + "configure(active=True, **more)\n", False),
    (HEADER + "configure(active=True)\n", False),
    (HEADER + "return\nconfigure(active=True, active=True)\n", False),
])
def test_compiler_contract_on_pinned_file(text, expected):
    raw = text.encode()
    ref = SourceReference(path="client.py", language="python", start=1, end=text.count("\n"),
                          blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
                          sha256=hashlib.sha256(raw).hexdigest(), projection="test")
    for current in (ref, ref.model_copy(update={"blob": "e" * 40})):
        report = CausalInvestigation(investigation_id="compiler", revision="b" * 40)
        _analyze_file(current, raw, report)
        assert any(h.code == RULE and h.state == "VERIFIED_STATIC_DEFECT"
                   for h in report.hypotheses) == (expected and current is ref)


@pytest.mark.asyncio
@pytest.mark.parametrize("statement,editable", [
    ("request('é', timeout=30, timeout=30)", True),
    ("configure(ready=True, ready=True, step=2)", True),
    ("configure(ready=True, ready=1)", False),
    ("configure(ready=load(), ready=load())", False),
    ("configure(ready=True, step=2, ready=True)", False),
    ("def combine(x, x): pass", False),
    ("configure(x=1, x=1)\nconfigure(y=1, y=1)", False),
])
async def test_publication_and_literal_edit_contract(tmp_path, statement, editable):
    text = HEADER + statement + "\n"
    manifest, claims = scan(tmp_path, {"client.py": text})
    results = await _run_verifier({"candidate_findings": claims}, str(tmp_path))
    (finding,) = [item for item in results["verified_findings"] if item.detector_id == RULE]
    assert finding.evidences[0].start_line == 3
    plan = build_model_free_plan(finding, manifest=manifest)
    capability = remediation_capability(finding, mode="DETERMINISTIC")
    assert capability["plan"] and capability["patch"] == editable
    if not editable:
        with pytest.raises(ValueError, match="No supported"):
            build_model_free_patch(finding, plan, {"client.py": text}, manifest)
        return
    patch = build_model_free_patch(finding, plan, {"client.py": text}, manifest)
    fixed = text.replace(", timeout=30", "", 1).replace("ready=True, ", "", 1)
    assert "+" + fixed.splitlines()[2] in patch.unified_diff
    compile(fixed, "<reference>", "exec", dont_inherit=True)
    assert replay_python_target(finding, manifest, str(tmp_path), {"client.py": fixed})
    for wrong in ("", fixed.replace("30", "5").replace("True", "False"), fixed + "other = 4\n"):
        assert not replay_python_target(finding, manifest, str(tmp_path), {"client.py": wrong})


@pytest.mark.asyncio
async def test_verifier_compiles_current_bytes_even_with_inconsistent_detector(tmp_path):
    _, (candidate,) = scan(tmp_path, {"client.py": "configure(x=1, x=1)\n"})
    (tmp_path / "client.py").write_bytes(b"configure(x=1, y=1)\n")
    result = await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path))
    assert not result["verified_findings"] and result["rejected_findings"]
