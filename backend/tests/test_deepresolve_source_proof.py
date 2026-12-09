import json
from types import SimpleNamespace

from app.agent_runtime.deepresolve_projection import Location
from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

SOURCE = b'def f(x):\n    y = x + 1\n    return y\n'
REV = 'a' * 40


def evidence():
    snippet = '    return y'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha=REV, file_path='a.py',
                            start_line=3, end_line=3, file_sha256=digest(SOURCE), snippet_sha256=digest(snippet.encode())))
    return SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=3, end_line=3, code_snippet=snippet)


def proof(ev=None, source=SOURCE):
    return build_proof(source, ev or evidence(), revision=REV, detector_kind='other', source_tool='other', detector_id='other')


def test_source_proof_binds_complete_source_and_slice():
    record = proof()
    assert record['slice_sites'] == [{'line': 2, 'context': []}, {'line': 3, 'context': []}]
    assert record['replay_rule'] is None
    assert 'source' not in record
    assert proof(source=SOURCE + b'\n') is None
    ev = evidence()
    ev.code_snippet = '    return x'
    assert proof(ev) is None


def apply(record, **overrides):
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': ['NO_QUALIFIED_CAUSE_RULE']}
    expected = {key: record[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    args = dict(expected=expected, location=Location('a.py', 3, 3), detector_kind='other', source_tool='other',
                detector_id='other', rule_id='other', finding_ref='f', evidence_ref='e')
    apply_proof(result, record, **{**args, **overrides})
    return result


def test_slice_is_navigation_only_and_tampered_certificate_abstains():
    record = proof()
    assert apply(record)['source_slice']['ref'] == 'f:source_proof'
    assert apply(record)['root_cause'] is None
    assert 'source_slice' not in apply(record, expected={})
    record['slice_sites'][0]['context'] = [[0, 1]]
    assert 'source_slice' not in apply(record)


def test_replay_rule_requires_matching_authority():
    record = proof()
    record['replay_rule'] = 'ASYNC_BLOCKING_CALL'
    assert apply(record)['root_cause'] is None
    result = apply(record, detector_kind='static_scanner', source_tool='repolens-python-correctness',
                   detector_id='ASYNC_BLOCKING_CALL', rule_id='ASYNC_BLOCKING_CALL')
    assert result['status'] == 'RECORDED_STATIC_WITNESS'
    assert 'SCAN_TIME_DETECTOR_REPLAY' in result['limitations']
    assert result['cause_evidence'] == ['f:source_proof', 'e']


def test_cross_module_certificate_bound_to_anchor_and_navigation_only():
    files = {'a.py': b'from helper import inc\ndef f(x):\n    return inc(x)\n',
             'helper.py': b'def inc(x):\n    return x + 1\n'}
    ev = evidence()
    ev.code_snippet = '    return inc(x)'
    ev.context_notes = json.dumps({**json.loads(ev.context_notes), 'file_sha256': digest(files['a.py']),
                                   'snippet_sha256': digest(ev.code_snippet.encode())})
    record = build_proof(files['a.py'], ev, revision=REV, detector_kind='other', source_tool='other', detector_id='other',
                         module_loader=files.get, module_exists=files.__contains__)
    assert record is not None and record['slice_sites'] == []
    result = apply(record)
    assert result['root_cause'] is None
    assert result['cross_module_slice']['kind'] == 'CLOSED_WORLD_PYTHON_VALUE_DEPENDENCE'
    record['cross_module']['files']['a.py']['sha256'] = 'b' * 64
    assert 'cross_module_slice' not in apply(record)



def test_conditional_failure_does_not_promote_unrelated_finding():
    source = b'def f(x):\n    d = x - 2\n    return 8 // d\n'
    ev = evidence()
    ev.code_snippet = '    return 8 // d'
    ev.context_notes = json.dumps({**json.loads(ev.context_notes), 'file_sha256': digest(source),
                                   'snippet_sha256': digest(ev.code_snippet.encode())})
    record = proof(ev, source)
    result = apply(record)
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
    assert result['conditional_failure']['code'] == 'ZERO_DIVISOR'
    assert result['conditional_failure']['dependency_lines'] == [2]
    assert 'NO_INCIDENT_CAUSALITY' in result['limitations']
    record['path_witness']['line'] = 2
    assert 'conditional_failure' not in apply(record)


def test_assertion_witness_is_conditional_and_assumptions_are_explicit():
    source = b'def f(x):\n    d = x*x - 18769\n    assert d != 0\n'
    ev = evidence()
    ev.code_snippet = '    assert d != 0'
    ev.context_notes = json.dumps({**json.loads(ev.context_notes), 'file_sha256': digest(source),
                                   'snippet_sha256': digest(ev.code_snippet.encode())})
    record = proof(ev, source)
    result = apply(record)
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
    witness = result['conditional_failure']
    assert witness['code'] == 'ASSERTION_FAILED' and witness['inputs'][0] ** 2 == 18769
    assert 'ASSERTIONS_ENABLED_ASSUMPTION' in result['limitations']
    assert 'NO_INCIDENT_CAUSALITY' in result['limitations']


def test_branch_union_certificate_is_explicitly_navigation_only():
    files = {'a.py': b'from helper import inc\ndef f(x):\n    return inc(x)\n',
             'helper.py': b'def inc(x):\n    if x:\n        return x + 1\n    return x - 1\n'}
    ev = evidence()
    ev.code_snippet = '    return inc(x)'
    ev.context_notes = json.dumps({**json.loads(ev.context_notes), 'file_sha256': digest(files['a.py']),
                                   'snippet_sha256': digest(ev.code_snippet.encode())})
    record = build_proof(files['a.py'], ev, revision=REV, detector_kind='other', source_tool='other', detector_id='other',
                         module_loader=files.get, module_exists=files.__contains__)
    result = apply(record)
    assert result['cross_module_slice']['control_flow'] == 'BOUNDED_BRANCH_UNION'
    assert 'BRANCH_UNION_NOT_FEASIBILITY_PROOF' in result['limitations']
    assert result['root_cause'] is None
