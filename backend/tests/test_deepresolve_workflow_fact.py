"""Configuration structure contrastive cases; never execute actions."""
import json
from types import SimpleNamespace

import pytest

from app.agent_runtime.deepresolve_projection import Location
from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest, eligible_source_path
from app.agent_runtime.deepresolve_workflow_fact import mutable_reference, WORKFLOW_RULE, WORKFLOW_SOURCE

SOURCE = 'name: Example\non: push\njobs:\n  check:\n    steps:\n      - uses: example/tool@v2\n'
PATH = '.github/workflows/check.yml'


@pytest.mark.parametrize('ref,expected', [('v2', True), ('refs/tags/release', True), ('a'*40, False),
    ('A'*40, False), ('${{ inputs.version }}', False), ('', False)])
def test_literal_external_reference(ref, expected):
    assert mutable_reference(SOURCE.replace('v2', ref), 6) is expected


@pytest.mark.parametrize('source,anchor,expected', [
    ('jobs:\n  call:\n    uses: example/workflows/.github/workflows/test.yml@main\n', 3, True),
    ('jobs:\n  check:\n    steps:\n      - name: Check\n        uses: "example/tool@v2" # comment\n', 5, True),
    ('jobs:\n  check:\n    steps:\n      - uses: ./local\n', 4, False),
    ('jobs:\n  check:\n    steps:\n      - run: |\n          uses: example/tool@v2\n', 5, False),
    ('jobs:\n  check:\n    steps:\n      - env:\n          uses: example/tool@v2\n', 5, False),
    ('jobs:\n  check:\n    strategy:\n      matrix:\n        uses: example/tool@v2\n', 5, False),
    ('jobs:\n  check:\n    steps:\n      - uses: example/tool@v2\n        uses: example/tool@v3\n', 4, False),
    ('jobs:\n  check:\n    steps:\n      - uses: &a example/tool@v2\n      - uses: *a\n', 4, False),
    ('jobs:\n  check:\n    steps:\n      - uses: !custom example/tool@v2\n', 4, False),
    ('jobs:\n  check:\n    steps:\n      - uses: >\n          example/tool@v2\n', 4, False),
    (SOURCE + '\n---\n' + SOURCE, 6, False),
])
def test_structure_scope_and_ambiguous_yaml(source, anchor, expected):
    assert mutable_reference(source, anchor) is expected


def test_budgets_and_path():
    assert not mutable_reference(SOURCE + '#' * 65536, 6)
    assert not mutable_reference('x: ' + '[' * 40 + '0' + ']' * 40 + '\n' + SOURCE, 7)
    assert not mutable_reference(SOURCE, True)
    assert eligible_source_path(PATH)
    assert not eligible_source_path('workflow.yml')
    assert not eligible_source_path('.github/workflows/../check.yml')


def test_attested_workflow_certificate_and_exact_rule():
    source = SOURCE.encode()
    snippet = SOURCE.splitlines()[5]
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path=PATH, start_line=6, end_line=6,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    ev = SimpleNamespace(id='e', file_path=PATH, start_line=6, end_line=6, code_snippet=snippet, context_notes=notes)
    args = dict(revision='a'*40, detector_kind='static_scanner', source_tool=WORKFLOW_SOURCE, detector_id=WORKFLOW_RULE)
    proof = build_proof(source, ev, **args)
    assert proof and proof['workflow_rule'] == WORKFLOW_RULE
    assert build_proof(source + b'\n', ev, **args) is None
    assert build_proof(source, ev, **{**args, 'source_tool': 'other'}) is None
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    opts = dict(expected=expected, location=Location(PATH, 6, 6), detector_kind='static_scanner',
                source_tool=WORKFLOW_SOURCE, detector_id=WORKFLOW_RULE, rule_id=WORKFLOW_RULE,
                finding_ref='f', evidence_ref='e')
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': ['NO_QUALIFIED_CAUSE_RULE']}
    apply_proof(result, proof, **opts)
    assert result['cause_code'] == WORKFLOW_RULE and result['cause_evidence'] == ['f:source_proof', 'e']
    assert 'NO_RUNTIME_PROOF' in result['limitations']
    other = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(other, proof, **{**opts, 'detector_id': 'other'})
    assert other['root_cause'] is None


def test_larger_ast_only_admits_exact_existing_detector_replay(monkeypatch):
    import sys
    from app.agent_runtime import deepresolve_source_proof as sp

    source = ('def f():\n' + '    x = 1\n' * 1100 + '    return x\n').encode()
    anchor = 1102
    snippet = '    return x'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=anchor, end_line=anchor,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    ev = SimpleNamespace(id='e', file_path='a.py', start_line=anchor, end_line=anchor,
                         code_snippet=snippet, context_notes=notes)
    replay = SimpleNamespace(detector_id='ASYNC_BLOCKING_CALL', source_tool=sp.SOURCE, evidence=ev)
    # This isolates budget admission, not the existing detector's semantics.
    monkeypatch.setitem(sys.modules, 'app.analysis.python_correctness', SimpleNamespace(
        python_correctness_findings=lambda *args: iter([replay])))
    args = dict(revision='a'*40, detector_kind='static_scanner', source_tool=sp.SOURCE,
                detector_id='ASYNC_BLOCKING_CALL')
    proof = build_proof(source, ev, **args)
    assert proof and proof['replay_rule'] == 'ASYNC_BLOCKING_CALL'
    assert proof['slice_sites'] == [] and 'path_witness' not in proof
    assert build_proof(source, ev, **{**args, 'detector_id': 'other'}) is None
    monkeypatch.setattr(sp, 'MAX_REPLAY_AST', 3000)
    assert build_proof(source, ev, **args) is None
