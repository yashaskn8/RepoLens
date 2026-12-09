"""Native SMT regression tests with independent integer oracles."""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from app.agent_runtime import deepresolve_smt as smt
from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


@pytest.fixture
def native(monkeypatch):
    monkeypatch.setenv('REPOLENS_DEEPRESOLVE_SMT', '1')
    fn = ast.parse('def f(x):\n    return 1 // (x - 2)\n').body[0]
    if (2,) not in smt.candidates(fn, ['x'], 2, 100):
        if os.environ.get('REPOLENS_REQUIRE_NATIVE_SMT') == '1':
            pytest.fail('Native SMT backend required but unavailable')
        pytest.skip('Native Z3 runtime unavailable')


@pytest.mark.parametrize('quotient,remainder', [(1234,13), (-1234,13), (7654,11), (-5432,5)])
def test_divmod_rare_conditions(native, monkeypatch, quotient, remainder):
    source = f'def f(x):\n    if x // 17 == {quotient} and x % 17 == {remainder}:\n        return 1 // 0\n    return 0\n'
    result = find_witness(source, 3)
    assert result and result['candidate_solver'] == 'Z3_NATIVE'
    assert result['inputs'] == [17*quotient+remainder]
    assert valid_witness(result, 3, 4)
    assert not valid_witness({**result, 'candidate_solver': 'unverified'}, 3, 4)
    monkeypatch.delenv('REPOLENS_DEEPRESOLVE_SMT')
    assert find_witness(source, 3) is None


def test_two_integer_inputs(native):
    source = ('def f(x,y):\n    if x // 17 == 1234 and x % 17 == 13 and y == x + 100:\n'
              '        return 1 // 0\n    return 0\n')
    result = find_witness(source, 3)
    assert result['inputs'] == [20991, 21091]
    assert result['candidate_solver'] == 'Z3_NATIVE'


def test_assignment_and_assertion(native):
    source = ('def f(x):\n    d = x % 271 - 137\n    if x // 271 == 123:\n'
              '        assert d != 0\n    return 0\n')
    result = find_witness(source, 4)
    assert result['code'] == 'ASSERTION_FAILED' and result['inputs'] == [33470]
    assert result['candidate_solver'] == 'Z3_NATIVE'


def test_contradictions_and_guards(native):
    source = ('def f(x):\n    if x // 17 == 1234 and x % 17 == 17:\n'
              '        return 1 // 0\n    return 0\n')
    assert find_witness(source, 3) is None
    source = ('def f(x):\n    if x // 17 == 1234 and x % 17 == 13:\n'
              '        return 0\n    return 1 // (x - 20991)\n')
    assert find_witness(source, 4) is None


def test_bad_solver_candidate_never_promotes_fault(monkeypatch):
    monkeypatch.setattr('app.agent_runtime.deepresolve_path_witness.smt_candidates', lambda *a: ((20991,),))
    assert find_witness('def f(x):\n    if x == 20991:\n        return 0\n    return 1 // (x-20991)\n', 4) is None


def test_disabled_does_not_start_process(monkeypatch):
    monkeypatch.delenv('REPOLENS_DEEPRESOLVE_SMT', raising=False)
    def unexpected(*args, **kwargs):
        pytest.fail('Disabled solver launched a process')
    monkeypatch.setattr(smt.subprocess, 'run', unexpected)
    fn = ast.parse('def f(x):\n    return 1 // x\n').body[0]
    assert smt.candidates(fn, ['x'], 2, 100) == ()


@pytest.mark.parametrize('stdout,returncode', [(b'not-json',0),(b'[[true]]',0),(b'[[1001]]',0),(b'[[1,2]]',0),(b'[[0]]',1)])
def test_malformed_or_failed_worker_abstains(monkeypatch, stdout, returncode):
    monkeypatch.setenv('REPOLENS_DEEPRESOLVE_SMT', '1')
    monkeypatch.setattr(smt.subprocess, 'run', lambda *a, **k: SimpleNamespace(stdout=stdout, returncode=returncode))
    fn = ast.parse('def f(x):\n    return 1 // x\n').body[0]
    assert smt.candidates(fn, ['x'], 2, 100) == ()


def test_timeout_abstains(monkeypatch):
    monkeypatch.setenv('REPOLENS_DEEPRESOLVE_SMT', '1')
    def fail(*a, **k):
        raise subprocess.TimeoutExpired('worker', 2)
    monkeypatch.setattr(smt.subprocess, 'run', fail)
    fn = ast.parse('def f(x):\n    return 1 // x\n').body[0]
    assert smt.candidates(fn, ['x'], 2, 100) == ()


def test_worker_rejects_nonconstraint_tokens(native):
    worker = Path(smt.__file__).with_name('deepresolve_smt_worker.py')
    request = {'goals': [['(= v0 0) (check-sat)']], 'dimensions': 1, 'bound': 10}
    result = subprocess.run([sys.executable, '-I', '-S', str(worker)], input=json.dumps(request).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
    assert not result.stdout


def test_source_certificate_keeps_solver_witness_conditional(native):
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = b'def f(x):\n    if x // 17 == 1234 and x % 17 == 13:\n        return 1 // 0\n    return 0\n'
    snippet = '        return 1 // 0'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=3, end_line=3,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=3,
                               end_line=3, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other', source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 3, 3),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['conditional_failure']['candidate_solver'] == 'Z3_NATIVE'
    assert 'Z3_CANDIDATE_CONCRETE_REPLAY' in result['limitations']
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
