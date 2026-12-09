import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


@pytest.mark.parametrize('source,anchor,code', [
    ('def f(x):\n    d = x - 2\n    return 8 // d\n', 3, 'ZERO_DIVISOR'),
    ('def f(x):\n    if x == 7:\n        return 1 / (x - 7)\n    return 1\n', 3, 'ZERO_DIVISOR'),
    ('def f(x):\n    items = [1, 2]\n    return items[x]\n', 3, 'INDEX_OUT_OF_RANGE'),
    ('def f():\n    x = None\n    return x + 1\n', 3, 'NONE_ARITHMETIC'),
    ('def f(x):\n    if x == 0:\n        x = 1\n    return 4 % x\n', 4, None),
    ('def f(x):\n    if x == 0:\n        return 1\n    return 4 // x\n', 4, None),
    ('def f():\n    return [1, 2][-1]\n', 2, None),
    ('def f():\n    return 1\n    return 1 // 0\n', 3, None),
    ('def f():\n    x = 1 // 0\n    return x // 0\n', 3, None),
    ('def f(x):\n    return unknown(x) // 0\n', 2, None),
    ('def f():\n    x = 1; return 1 // 0\n', 2, None),
    ('def f():\n    return 1 // 0\ndef other(x=unknown()):\n    return x\n', 2, None),
    ('def f():\n    return 2 ** 1000000 // 0\n', 2, None),
    ('def f():\n    return 1 / 2\n', 2, None),
])
def test_contrastive_paths(source, anchor, code):
    witness = find_witness(source, anchor)
    assert (witness['code'] if witness else None) == code
    if witness:
        assert valid_witness(witness, anchor, len(source.splitlines()))
        assert witness == find_witness(source, anchor)


def test_dependency_origin_and_certificate_rejection():
    source = 'def f(x):\n    a = x - 2\n    b = a\n    return 8 // b\n'
    w = find_witness(source, 4)
    assert w['inputs'] == [2] and w['dependency_lines'] == [2, 3]
    assert not valid_witness({**w, 'dependency_lines': [99]}, 4, 4)
    assert not valid_witness({**w, 'inputs': [True]}, 4, 4)
    assert not valid_witness({**w, 'code': []}, 4, 4)
    assert not valid_witness({**w, 'trace': [2, 2, 4]}, 4, 4)


@pytest.mark.parametrize('source,anchor,code', [
    ('def f(x):\n    if x == 50000:\n        return 1 // (x - 50000)\n    return 1\n', 3, 'ZERO_DIVISOR'),
    ('def f(x):\n    if x == -50000:\n        return 1 // (x + 50000)\n    return 1\n', 3, 'ZERO_DIVISOR'),
    ('def f(x):\n    d = {1: 2}\n    return d[x]\n', 3, 'MISSING_MAPPING_KEY'),
    ('def f():\n    return {1: 2}[1]\n', 2, None),
    ('def f(x):\n    if x:\n        y = 3\n    return y\n', 4, 'UNBOUND_LOCAL'),
    ('def f(x):\n    if x:\n        y = 3\n    else:\n        y = 4\n    return y\n', 6, None),
    ('def f():\n    x = None\n    return x[0]\n', 3, 'NONE_SUBSCRIPT'),
    ('def f(x):\n    return x and 1 // x\n', 2, None),
    ('def f(x):\n    return x or 1 // x\n', 2, 'ZERO_DIVISOR'),
    ('def f():\n    x = None\n    if x is not None:\n        return x + 1\n    return 0\n', 4, None),
    ('def f():\n    x = 1 / 2\n    return x // 0\n', 3, 'ZERO_DIVISOR'),
    ('def f():\n    return {**unknown}[0]\n', 2, None),
])
def test_extended_path_counterexamples(source, anchor, code):
    result = find_witness(source, anchor)
    assert (result['code'] if result else None) == code
    if result:
        assert valid_witness(result, anchor, len(source.splitlines()))


@pytest.mark.parametrize('boundary', [-99999, -17, 0, 3, 17, 99999])
def test_generated_arithmetic_pairs(boundary):
    # Independent arithmetic oracle over a fixed synthetic template, no repo execution.
    positive = f'def f(x):\n    d = x - ({boundary})\n    return 9 // d\n'
    witness = find_witness(positive, 3)
    assert witness and witness['code'] == 'ZERO_DIVISOR'
    assert witness['inputs'][0] - boundary == 0
    guarded = f'def f(x):\n    d = x - ({boundary})\n    if d == 0:\n        return 0\n    return 9 // d\n'
    assert find_witness(guarded, 5) is None


def test_control_dependencies_on_fault_path():
    result = find_witness('def f(x):\n    if x == 7:\n        return 1 // 0\n    return 0\n', 3)
    assert result['inputs'] == [7]
    assert result['dependency_lines'] == [2]
