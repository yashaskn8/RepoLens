"""Deterministic nonlinear and explicit-invariant counterexamples."""
from itertools import product
import random

import pytest

from app.agent_runtime.deepresolve_interval import bounds, solve
from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


def oracle(row, x, y):
    a, b, c, d, e, f = row
    return a + b*x + c*y + d*x*x + e*x*y + f*y*y


@pytest.mark.parametrize('root', [137, 287, 431, 773])
def test_quadratic_divisor_requires_refinement(root, monkeypatch):
    source = f'def f(x):\n    d = x*x - {root*root}\n    return 1 // d\n'
    witness = find_witness(source, 3)
    assert witness and witness['code'] == 'ZERO_DIVISOR'
    assert witness['inputs'][0] ** 2 == root*root
    assert valid_witness(witness, 3, 3)
    monkeypatch.setattr('app.agent_runtime.deepresolve_path_witness.interval_candidates', lambda *args: ())
    assert find_witness(source, 3) is None


@pytest.mark.parametrize('x,y', [(137, 193), (43, 277), (211, 307)])
def test_two_variable_nonlinear_guard(x, y):
    source = (f'def f(x, y):\n    if x*x == {x*x} and y*y == {y*y}:\n'
              '        return 1 // 0\n    return 0\n')
    witness = find_witness(source, 3)
    assert witness and witness['code'] == 'ZERO_DIVISOR'
    a, b = witness['inputs']
    assert a*a == x*x and b*b == y*y
    assert witness['dependency_lines'] == [2]


def test_nonlinear_guard_and_prior_failure_do_not_confirm():
    assert find_witness('def f(x):\n    d = x*x - 18769\n    if d == 0:\n        return 0\n    return 1 // d\n', 5) is None
    assert find_witness('def f(x):\n    if x*x == -1:\n        return 1 // 0\n    return 0\n', 3) is None
    assert find_witness('def f(x):\n    d = x*x - 18769\n    a = 1 // d\n    return 1 // d\n', 4) is None


@pytest.mark.parametrize('source,anchor,expected', [
    ('def f(x):\n    assert x >= 0\n    return x\n', 2, 'ASSERTION_FAILED'),
    ('def f(x):\n    if x*x == 18769:\n        assert x != x\n    return x\n', 3, 'ASSERTION_FAILED'),
    ('def f(x):\n    d = x*x - 18769\n    assert d != 0, "nonzero"\n    return d\n', 3, 'ASSERTION_FAILED'),
    ('def f(x):\n    d = x*x - 18769\n    assert d != 0\n    return 1 // d\n', 4, None),
    ('def f(x):\n    assert x == x\n    return x\n', 2, None),
    ('def f(x):\n    assert False, unknown()\n    return x\n', 2, None),
    ('def f():\n    return 0\n    assert False\n', 3, None),
])
def test_explicit_assertion_semantics(source, anchor, expected):
    witness = find_witness(source, anchor)
    assert (witness['code'] if witness else None) == expected
    if witness:
        assert valid_witness(witness, anchor, len(source.splitlines()))


def test_interval_enclosure_against_exhaustive_integer_oracle():
    rng = random.Random(271828)
    for _ in range(300):
        row = tuple(rng.randint(-9, 9) for _ in range(6))
        box = tuple(tuple(sorted((rng.randint(-5, 5), rng.randint(-5, 5)))) for _ in range(2))
        lo, hi = bounds(row, box)
        values = [oracle(row, x, y) for x, y in product(*(range(a, b+1) for a, b in box))]
        assert lo <= min(values) <= max(values) <= hi


def test_small_domain_quadratic_solver_against_exhaustive_oracle():
    rng = random.Random(314159)
    for _ in range(200):
        rows = [(tuple(rng.randint(-5, 5) for _ in range(6)), 'eq'),
                (tuple(rng.randint(-5, 5) for _ in range(6)), 'le')]
        expected = {(x, y) for x, y in product(range(-3, 4), repeat=2)
                    if oracle(rows[0][0], x, y) == 0 and oracle(rows[1][0], x, y) <= 0}
        actual = solve(rows, 2, 3, [768])
        assert bool(actual) == bool(expected)
        assert set(actual) <= expected


def test_exhausted_refinement_is_not_a_safety_proof(monkeypatch):
    monkeypatch.setattr('app.agent_runtime.deepresolve_interval.MAX_BOXES', 0)
    assert find_witness('def f(x):\n    return 1 // x\n', 2)['inputs'] == [0]
    assert find_witness('def f(x):\n    return 1 // (x*x - 18769)\n', 2) is None
