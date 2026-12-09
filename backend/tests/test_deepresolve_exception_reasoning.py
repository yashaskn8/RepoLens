"""Contrastive exception-flow cases; no execution of target source."""
import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


@pytest.mark.parametrize('handler', ['ZeroDivisionError', 'ArithmeticError', 'Exception', 'BaseException', '(ValueError, ZeroDivisionError)', ''])
def test_caught_fault_does_not_escape(handler):
    # Only known builtin exception types are admitted; unknown tuple members abstain.
    source = f'def f():\n    try:\n        return 1 // 0\n    except{(" " + handler) if handler else ""}:\n        return 0\n'
    assert find_witness(source, 3) is None


@pytest.mark.parametrize('handler', ['TypeError', 'LookupError', 'AssertionError', 'NameError'])
def test_unmatched_handler_preserves_failure(handler):
    source = f'def f():\n    try:\n        return 1 // 0\n    except {handler}:\n        return 0\n'
    result = find_witness(source, 3)
    assert result and result['code'] == 'ZERO_DIVISOR'
    assert valid_witness(result, 3, 5)


def test_handler_state_leads_to_new_fault():
    source = 'def f():\n    try:\n        x = 1 // 0\n    except ZeroDivisionError:\n        x = 0\n    return 1 // x\n'
    result = find_witness(source, 6)
    assert result and result['trace'] == [2, 3, 4, 5, 6]
    assert result['dependency_lines'] == [2, 3, 4, 5]
    assert valid_witness(result, 6, 6)
    assert find_witness(source, 3) is None


def test_first_handler_wins():
    source = 'def f():\n    try:\n        x = 1 // 0\n    except ArithmeticError:\n        x = 1\n    except ZeroDivisionError:\n        x = 0\n    return 1 // x\n'
    assert find_witness(source, 8) is None


def test_else_runs_only_without_exception():
    source = 'def f():\n    try:\n        x = 2\n    except ArithmeticError:\n        x = 1\n    else:\n        x = 0\n    return 1 // x\n'
    result = find_witness(source, 8)
    assert result and result['trace'] == [2, 3, 7, 8]
    assert valid_witness(result, 8, 8)
    assert find_witness(source.replace('x = 2', 'x = 1 // 0'), 8) is None


def test_else_and_handler_exceptions_are_not_recaught_by_same_try():
    source = 'def f():\n    try:\n        x = 1\n    except ArithmeticError:\n        return 0\n    else:\n        return 1 // 0\n'
    assert find_witness(source, 7)['code'] == 'ZERO_DIVISOR'
    source = 'def f():\n    try:\n        x = 1 // 0\n    except ArithmeticError:\n        return 1 // 0\n'
    assert find_witness(source, 5)['code'] == 'ZERO_DIVISOR'


def test_outer_handler_catches_inner_handler_fault():
    source = 'def f():\n    try:\n        try:\n            x = 1 // 0\n        except ArithmeticError:\n            return 1 // 0\n    except ArithmeticError:\n        return 0\n'
    assert find_witness(source, 6) is None


@pytest.mark.parametrize('expression,handler', [('[1][2]', 'LookupError'), ('{1:2}[3]', 'LookupError'), ('None + 1', 'TypeError'), ('None[0]', 'TypeError')])
def test_modeled_builtin_hierarchy(expression, handler):
    source = f'def f():\n    try:\n        x = {expression}\n    except {handler}:\n        x = 0\n    return 1 // x\n'
    result = find_witness(source, 6)
    assert result and result['code'] == 'ZERO_DIVISOR'
    assert find_witness(source, 3) is None


@pytest.mark.parametrize('source,anchor', [
    ('def f():\n    try:\n        return 1 // 0\n    finally:\n        return 0\n', 3),
    ('def f(Exception):\n    try:\n        return 1 // 0\n    except Exception:\n        return 0\n', 3),
    ('def Exception():\n    return 0\ndef f():\n    try:\n        return 1 // 0\n    except Exception:\n        return 0\n', 5),
    ('def f():\n    try:\n        return 1 // 0\n    except ZeroDivisionError as e:\n        return 0\n', 3),
    ('def f():\n    try:\n        return 1 // 0\n    except unknown():\n        return 0\n', 3),
    ('def f():\n    try:\n        return 1 // 0\n    except Exception:\n        break\n', 3),
])
def test_unsupported_exception_semantics_abstain(source, anchor):
    assert find_witness(source, anchor) is None


def test_handled_fault_records_and_order_validation():
    source = 'def f():\n    try:\n        x = 1 // 0\n    except ZeroDivisionError:\n        x = 0\n    return 1 // x\n'
    result = find_witness(source, 6)
    assert result['handled_faults'] == [{'code': 'ZERO_DIVISOR', 'line': 3, 'handler_line': 4}]
    assert valid_witness(result, 6, 6)
    assert not valid_witness({**result, 'handled_faults': [{'code': 'ZERO_DIVISOR', 'line': 2, 'handler_line': 4}]}, 6, 6)
    assert not valid_witness({**result, 'handled_faults': result['handled_faults'] * 2}, 6, 6)


def test_known_tuple_handler_and_earlier_unbound_local():
    source = 'def f(x):\n    try:\n        y = z\n        z = 1\n    except (NameError, ArithmeticError):\n        y = 0\n    return 1 // y\n'
    result = find_witness(source, 7)
    assert result['handled_faults'] == [{'code': 'UNBOUND_LOCAL', 'line': 3, 'handler_line': 5}]
    assert valid_witness(result, 7, 7)


def test_source_proof_records_handled_exception_without_promoting_cause():
    import json
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = b'def f():\n    try:\n        x = 1 // 0\n    except ZeroDivisionError:\n        x = 0\n    return 1 // x\n'
    snippet = '    return 1 // x'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=6, end_line=6,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=6,
                               end_line=6, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other',
                        source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 6, 6),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['conditional_failure']['handled_faults'][0]['handler_line'] == 4
    assert 'RECORDED_HANDLED_EXCEPTIONS' in result['limitations']
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
