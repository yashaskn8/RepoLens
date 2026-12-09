from app.agent_runtime.deepresolve_slice import Site, backward_slice


SOURCE = '''def increment(x):
    y = x + 1
    return y

def calculate(a, b):
    first = a + 10
    second = b + 20
    left = increment(first)
    right = increment(second)
    return right
'''


def test_slice_preserves_call_site_context_and_excludes_unrelated_call():
    result = backward_slice(SOURCE, 10)
    assert result == (Site(2, ((9, 12),)), Site(3, ((9, 12),)), Site(7), Site(9), Site(10))
    assert Site(6) not in result and Site(8) not in result


def test_same_callee_has_distinct_contexts():
    source = SOURCE.replace('return right', 'return left + right')
    result = backward_slice(source, 10)
    assert Site(2, ((8, 11),)) in result and Site(2, ((9, 12),)) in result


def test_scope_and_control_flow_abstain():
    assert not backward_slice(SOURCE.replace('    return right', '    if right:\n        return right'), 10)
    assert not backward_slice(SOURCE.replace('def increment(x):', '@decorator\ndef increment(x):'), 11)
    assert not backward_slice(SOURCE.replace('    left = increment(first)', '    increment = first'), 10)
    assert not backward_slice('def f(x):\n    return f(x)\n', 2)
    assert not backward_slice('def f(x):\n    return unknown(x)\n', 2)


def test_bounds_and_anchor():
    assert not backward_slice(SOURCE, 1)
    assert not backward_slice(SOURCE + '\n' * 65536, 10)
    assert not backward_slice(SOURCE, True)


def test_module_definition_side_effects_and_ambiguous_statement_abstain():
    assert not backward_slice(SOURCE + '\ndef unrelated(x=unknown()):\n    return x\n', 10)
    assert not backward_slice(SOURCE + '\ndef unrelated(x: unknown()):\n    return x\n', 10)
    assert not backward_slice('def f(x):\n    y = x; z = y\n    return z\n', 2)
