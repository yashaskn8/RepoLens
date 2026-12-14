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


@pytest.mark.parametrize('expr,expected', [
    ('(x + 17) + x - 3', ((-7,),)),
    ('x + x - 13', ()),  # No integral root.
    ('x - 101', ()),     # Integral root outside the admitted bound.
])
def test_native_additive_denominator_respects_integer_domain(native, expr, expected):
    fn = ast.parse(f'def f(x):\n    return 1 // ({expr})\n').body[0]
    events = []
    assert smt.candidates(fn, ['x'], 2, 100, on_engine=lambda code, _: events.append(code)) == expected
    assert events[-1] == ('NATIVE_Z3_SAT' if expected else 'NATIVE_Z3_UNSAT')


def test_two_integer_inputs(native):
    source = ('def f(x,y):\n    if x // 17 == 1234 and x % 17 == 13 and y == x + 100:\n'
              '        return 1 // 0\n    return 0\n')
    result = find_witness(source, 3)
    assert result['inputs'] == [20991, 21091]
    assert result['candidate_solver'] == 'Z3_NATIVE'


@pytest.mark.parametrize('divisor', [17, -17, 1, -1])
@pytest.mark.parametrize('value', [-999_999, -18, -17, -1, 0, 1, 17, 18, 999_999])
def test_divmod_equality_conjunction_has_one_linear_constraint(divisor, value):
    quotient, remainder = divmod(value, divisor)
    node = ast.parse(f'y == 2 and (x % {divisor} == {remainder} and x // {divisor} == {quotient})', mode='eval').body
    expression = smt.condition(node, {'x': 'v0', 'y': 'v1'})
    divisor_text, quotient_text, remainder_text = (
        str(n) if n >= 0 else f'(- {-n})' for n in (divisor, quotient, remainder)
    )
    assert expression == f'(and (= v1 2) (= v0 (+ (* {divisor_text} {quotient_text}) {remainder_text})))'


@pytest.mark.parametrize('expression', ['x // 0', 'x % 0', 'x // 3.0', 'x % False'])
def test_unsupported_divisor_abstains(expression):
    assert smt.integer(ast.parse(expression, mode='eval').body, {'x': 'v0'}) is None


@pytest.mark.parametrize('value', [-20965, 20965])
def test_negative_divisor_translation_matches_python(native, value):
    divisor = -17
    quotient, remainder = divmod(value, divisor)
    source = (f'def f(x):\n    rem = x % {divisor}\n    if x // {divisor} == {quotient}:\n'
              f'        assert rem != {remainder}\n')
    fn = ast.parse(source).body[0]
    assert smt.candidates(fn, ['x'], 4, 100_000) == ((value,),)
    witness = find_witness(source, 4)
    assert witness['inputs'] == [value] and witness['candidate_solver'] == 'Z3_NATIVE'


@pytest.mark.parametrize('divisor', [19, -19])
@pytest.mark.parametrize('value', [506, -506])
def test_assigned_remainder_shares_a_linear_goal_with_branch_quotient(divisor, value):
    quotient, remainder = divmod(value, divisor)
    source = (f'def f(x):\n    leftover = x % {divisor}\n    if x // {divisor} == {quotient}:\n'
              f'        assert leftover != {remainder}\n')
    function = ast.parse(source).body[0]
    q, d, r = (smt.numeral(part) for part in (quotient, divisor, remainder))
    assert smt.goals_for(function, ['x'], 4) == ((f'(= v0 (+ (* {d} {q}) {r}))',),)
    invalid = source.replace(f'leftover != {remainder}', f'leftover != {divisor}')
    assert smt.goals_for(ast.parse(invalid).body[0], ['x'], 4) == (('(= 0 1)',),)
    different_divisor = source.replace(f'x % {divisor}', f'x % {divisor + 1}')
    goals = smt.goals_for(ast.parse(different_divisor).body[0], ['x'], 4)
    assert len(goals) == 1 and len(goals[0]) == 2


def test_native_negative_divmod_reliability(native, monkeypatch, record_property):
    from collections import Counter

    source = 'def f(x):\n    if x // 17 == -1234 and x % 17 == 13:\n        return 1 // 0\n    return 0\n'
    events = Counter()
    record = lambda event, count: events.update({event: count})
    legacy_results = Counter()
    with monkeypatch.context() as old:
        goals = (('(and (= (div v0 17) (- 1234)) (= (mod v0 17) 13))', '(= 0 0)'),
                 ('(and (= (div v0 17) (- 1234)) (= (mod v0 17) 13))',))
        old.setattr(smt, 'goals_for', lambda *args: goals)
        for _ in range(30):
            witness = find_witness(source, 3, on_engine=record)
            legacy_results['replayed' if witness and witness.get('candidate_solver') == 'Z3_NATIVE' else 'missed'] += 1
    record_property('legacy_divmod_30_replays', json.dumps(dict(legacy_results), sort_keys=True))
    record_property('legacy_divmod_30_outcomes', json.dumps(dict(events), sort_keys=True))

    events.clear()
    replayed = 0
    for _ in range(100):
        witness = find_witness(source, 3, on_engine=record)
        if valid_witness(witness, 3, 4) and witness.get('candidate_solver') == 'Z3_NATIVE':
            replayed += witness['inputs'] == [17 * -1234 + 13]
    record_property('linearized_divmod_100_replays', replayed)
    record_property('linearized_divmod_100_outcomes', json.dumps(dict(events), sort_keys=True))
    assert replayed == 100, events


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


@pytest.mark.parametrize(('stdout', 'returncode', 'outcome'), [
    (b'not-json', 0, 'INVALID_RESPONSE'),
    (b'{"outcomes":["SAT"],"models":[[true]]}', 0, 'INVALID_MODEL'),
    (b'{"outcomes":["SAT"],"models":[[1001]]}', 0, 'INVALID_MODEL'),
    (b'{"outcomes":["SAT"],"models":[[1,2]]}', 0, 'INVALID_MODEL'),
    (b'', 1, 'WORKER_FAILURE'),
    (b'{"outcomes":["SOLVER_UNAVAILABLE"],"models":[]}', 0, 'SOLVER_UNAVAILABLE'),
    (b'{"outcomes":["SOLVER_TIMEOUT"],"models":[]}', 0, 'SOLVER_TIMEOUT'),
    (b'{"outcomes":["RESOURCE_LIMIT"],"models":[]}', 0, 'RESOURCE_LIMIT'),
    (b'{"outcomes":["UNSAT"],"models":[]}', 0, 'UNSAT'),
])
def test_malformed_or_failed_worker_abstains(monkeypatch, stdout, returncode, outcome):
    monkeypatch.setenv('REPOLENS_DEEPRESOLVE_SMT', '1')
    monkeypatch.setattr(smt, 'sys', SimpleNamespace(platform='linux', executable=sys.executable))
    monkeypatch.setattr(smt.subprocess, 'run', lambda *a, **k: SimpleNamespace(stdout=stdout, returncode=returncode))
    fn = ast.parse('def f(x):\n    return 1 // x\n').body[0]
    outcomes = []
    assert smt.candidates(fn, ['x'], 2, 100, on_engine=lambda code, _: outcomes.append(code)) == ()
    assert outcomes[-1] == 'NATIVE_Z3_' + outcome


def test_timeout_abstains(monkeypatch):
    monkeypatch.setenv('REPOLENS_DEEPRESOLVE_SMT', '1')
    monkeypatch.setattr(smt, 'sys', SimpleNamespace(platform='linux', executable=sys.executable))
    def fail(*a, **k):
        raise subprocess.TimeoutExpired('worker', 2)
    monkeypatch.setattr(smt.subprocess, 'run', fail)
    fn = ast.parse('def f(x):\n    return 1 // x\n').body[0]
    outcomes = []
    assert smt.candidates(fn, ['x'], 2, 100, on_engine=lambda code, _: outcomes.append(code)) == ()
    assert outcomes == ['NATIVE_Z3_REQUEST', 'NATIVE_Z3_PARENT_TIMEOUT']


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
