"""Bounded loop reasoning with independent arithmetic and control-flow oracles."""
import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


def check(source, anchor, expected):
    witness = find_witness(source, anchor)
    assert (witness['code'] if witness else None) == expected
    if witness:
        assert valid_witness(witness, anchor, len(source.splitlines()))
        assert witness == find_witness(source, anchor)
    return witness


def test_while_state_updates_and_loop_exit():
    source = 'def f():\n    x = 3\n    while x > 0:\n        x -= 1\n    return 1 // x\n'
    witness = check(source, 5, 'ZERO_DIVISOR')
    assert witness['trace'] == [2, 3, 4, 3, 4, 3, 4, 3, 5]
    assert witness['loop_headers'] == [3]
    assert witness['dependency_lines'] == [2, 3, 4]


def test_while_guard_and_earlier_return():
    check('def f():\n    x = 3\n    while x > 1:\n        x -= 1\n    return 1 // x\n', 5, None)
    check('def f():\n    x = 3\n    while x > 0:\n        return 2\n    return 1 // 0\n', 5, None)


def test_continue_break_and_else():
    source = ('def f():\n    x = 10\n    for i in range(4):\n        if i == 1:\n'
              '            continue\n        if i == 3:\n            break\n        x -= 5\n'
              '    else:\n        x = 1\n    return 1 // x\n')
    witness = check(source, 11, 'ZERO_DIVISOR')
    assert witness['trace'].count(8) == 2
    assert 5 in witness['trace'] and 7 in witness['trace'] and 10 not in witness['trace']
    check(source.replace('if i == 3:', 'if i == 5:'), 11, None)


def test_zero_iteration_else_and_unbound_target():
    check('def f():\n    for i in range(0):\n        pass\n    return i\n', 4, 'UNBOUND_LOCAL')
    check('def f():\n    x = 1\n    for i in range(0):\n        x = 2\n    else:\n        x = 0\n    return 1 // x\n', 7, 'ZERO_DIVISOR')


def test_nested_loop_iteration_context():
    source = ('def f():\n    n = 4\n    for i in range(2):\n        for j in range(2):\n'
              '            n -= 1\n    return 1 // n\n')
    witness = check(source, 6, 'ZERO_DIVISOR')
    assert witness['loop_headers'] == [3, 4]
    assert witness['trace'].count(5) == 4


def test_literal_iterables_negative_range_and_failure_inside_loop():
    check('def f():\n    x = 3\n    for i in [1, 2]:\n        x -= i\n    return 1 // x\n', 5, 'ZERO_DIVISOR')
    check('def f():\n    x = 6\n    for i in range(3, 0, -1):\n        x -= i\n    return 1 // x\n', 5, 'ZERO_DIVISOR')
    w = check('def f():\n    for i in range(3):\n        x = 1 // (i - 2)\n    return 0\n', 3, 'ZERO_DIVISOR')
    assert w['trace'] == [2, 3, 2, 3, 2, 3]


@pytest.mark.parametrize('source,anchor', [
    ('def f():\n    while True:\n        pass\n    return 1 // 0\n', 4),
    ('def f():\n    for i in range(100):\n        pass\n    return 1 // 0\n', 4),
    ('def f():\n    for i in range(1, 2, 0):\n        pass\n    return 1 // 0\n', 4),
    ('def f(range):\n    for i in range(2):\n        pass\n    return 1 // 0\n', 4),
    ('def range(x):\n    return x\ndef f():\n    for i in range(2):\n        pass\n    return 1 // 0\n', 6),
    ('def f():\n    for i in unknown():\n        pass\n    return 1 // 0\n', 4),
    ('def f():\n    if False:\n        break\n    return 1 // 0\n', 4),
    ('def f():\n    a = [1]\n    a += [2]\n    return 1 // 0\n', 4),
])
def test_unsupported_and_budgeted_paths_abstain(source, anchor):
    check(source, anchor, None)


def test_loop_certificate_rejects_unrecorded_backward_jump():
    source = 'def f():\n    x = 2\n    while x > 0:\n        x -= 1\n    return 1 // x\n'
    w = check(source, 5, 'ZERO_DIVISOR')
    assert not valid_witness({**w, 'loop_headers': [4]}, 5, 5)
    assert not valid_witness({**w, 'loop_headers': [True]}, 5, 5)
    assert not valid_witness({k: v for k, v in w.items() if k != 'loop_headers'}, 5, 5)


@pytest.mark.parametrize('count', range(1, 13))
def test_finite_loop_oracle(count):
    total = sum(range(count))
    source = (f'def f():\n    x = {total}\n    for i in range({count}):\n'
              '        x -= i\n    return 1 // x\n')
    w = check(source, 5, 'ZERO_DIVISOR')
    assert w['trace'].count(4) == count
    check(source.replace(f'x = {total}', f'x = {total+1}'), 5, None)


def test_loop_source_certificate_is_navigation_not_incident_causality():
    import json
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = b'def f():\n    x = 2\n    while x > 0:\n        x -= 1\n    return 1 // x\n'
    snippet = '    return 1 // x'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=5, end_line=5,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=5,
                               end_line=5, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other',
                        source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 5, 5),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['conditional_failure']['loop_headers'] == [3]
    assert 'BOUNDED_LOOP_PATH' in result['limitations']
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
