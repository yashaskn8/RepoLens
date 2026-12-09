"""Contrastive finalizer paths; only passive interpretation of fixed fixtures."""
import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


def check(source, anchor, code):
    result = find_witness(source, anchor)
    assert (result['code'] if result else None) == code
    if result:
        assert valid_witness(result, anchor, len(source.splitlines()))
        assert result == find_witness(source, anchor)
    return result


def test_cleanup_preserves_pending_fault_and_records_its_position():
    source = 'def f():\n    try:\n        return 1 // 0\n    finally:\n        x = 2\n'
    w = check(source, 3, 'ZERO_DIVISOR')
    assert w['trace'] == [2, 3, 5]
    assert w['fault_index'] == 1 and w['finalizer_entries'] == [2]
    assert not valid_witness({**w, 'fault_index': 2}, 3, 5)
    assert not valid_witness({**w, 'finalizer_entries': [1]}, 3, 5)


def test_cleanup_replaces_pending_fault():
    source = 'def f():\n    try:\n        return 1 // 0\n    finally:\n        return [1][2]\n'
    check(source, 3, None)
    w = check(source, 5, 'INDEX_OUT_OF_RANGE')
    assert w['dependency_lines'] == [2, 3]


def test_cleanup_changes_state_before_later_failure():
    source = 'def f():\n    try:\n        x = 1\n    finally:\n        x = 0\n    return 1 // x\n'
    w = check(source, 6, 'ZERO_DIVISOR')
    assert w['dependency_lines'] == [2, 5]
    check(source.replace('x = 0', 'x = 2'), 6, None)


def test_cleanup_return_suppresses_exception_and_later_statements():
    source = 'def f():\n    try:\n        return 1 // 0\n    finally:\n        return 0\n    return 1 // 0\n'
    check(source, 3, None)
    check(source, 6, None)


def test_cleanup_runs_on_return_and_can_replace_it():
    source = 'def f():\n    try:\n        return 1\n    finally:\n        return 1 // 0\n'
    check(source, 5, 'ZERO_DIVISOR')


def test_outer_handler_after_cleanup_preserves_trace():
    source = ('def f():\n    try:\n        try:\n            x = 1 // 0\n'
              '        finally:\n            y = 0\n    except ArithmeticError:\n        x = y\n    return 1 // x\n')
    check(source, 4, None)
    w = check(source, 9, 'ZERO_DIVISOR')
    assert w['trace'] == [2, 3, 4, 6, 7, 8, 9]
    record = w['handled_faults'][0]
    assert record == {'code': 'ZERO_DIVISOR', 'line': 4, 'handler_line': 7, 'fault_index': 2, 'handler_index': 4}
    assert not valid_witness({**w, 'handled_faults': [{**record, 'handler_index': 5}]}, 9, 9)
    assert not valid_witness({**w, 'finalizer_entries': []}, 9, 9)


def test_nested_cleanup_preserves_original_fault():
    source = ('def f():\n    try:\n        try:\n            return 1 // 0\n'
              '        finally:\n            x = 1\n    finally:\n        y = 2\n')
    w = check(source, 4, 'ZERO_DIVISOR')
    assert w['trace'] == [2, 3, 4, 6, 8]
    assert w['finalizer_entries'] == [3, 4]


@pytest.mark.parametrize('control', ['break', 'continue'])
def test_cleanup_runs_on_loop_control(control):
    source = (f'def f():\n    x = 2\n    for i in range(2):\n        try:\n            {control}\n'
              '        finally:\n            x = 0\n    return 1 // x\n')
    w = check(source, 8, 'ZERO_DIVISOR')
    assert w['trace'].count(7) == (1 if control == 'break' else 2)


def test_cleanup_does_not_hide_interpreter_limit():
    source = ('def f():\n    try:\n        while True:\n            pass\n'
              '    finally:\n        return 1 // 0\n')
    check(source, 6, None)


def test_cleanup_preserves_handler_order_and_else():
    source = ('def f():\n    try:\n        x = 1\n    except ArithmeticError:\n        x = 2\n'
              '    else:\n        x = 3\n    finally:\n        x -= 3\n    return 1 // x\n')
    check(source, 10, 'ZERO_DIVISOR')
    check(source.replace('x = 1', 'x = 1 // 0'), 10, None)


def test_source_proof_finalizer_is_conditional():
    import json
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = b'def f():\n    try:\n        return 1 // 0\n    finally:\n        x = 2\n'
    snippet = '        return 1 // 0'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=3, end_line=3,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=3,
                               end_line=3, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other',
                        source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 3, 3),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['conditional_failure']['fault_index'] == 1
    assert 'BOUNDED_FINALIZER_PATH' in result['limitations']
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
