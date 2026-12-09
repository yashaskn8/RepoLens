"""Contrastive arithmetic fixtures with independent integer oracles."""
from itertools import product
import random

import pytest

from app.agent_runtime.deepresolve_affine import solve
from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


@pytest.mark.parametrize('a,b,target', [(7, 0, 86415), (-9, 0, -90009), (13, 0, 123461),
    (17, 19, 91234), (4, -9, 43567), (-19, -23, -91234), (0, 7, 86415)])
def test_affine_divisor_witness(a, b, target):
    source = f'def f(x, y):\n    d = {a} * x + ({b}) * y - ({target})\n    return 1 // d\n'
    result = find_witness(source, 3)
    assert result and valid_witness(result, 3, 3)
    x, y = result['inputs']
    assert a*x+b*y == target
    assert result['code'] == 'ZERO_DIVISOR'


@pytest.mark.parametrize('x,y', [(12345, -23456), (-54321, 43210), (11111, 22222), (7654, -9876)])
def test_two_constraints_rare_branch(x, y):
    total, difference = x+y, x-y
    source = f'def f(x, y):\n    if x + y == ({total}) and x - y == ({difference}):\n        return 1 // 0\n    return 0\n'
    result = find_witness(source, 3)
    assert result and result['inputs'] == [x, y]
    assert result['dependency_lines'] == [2]
    assert find_witness(source.replace('1 // 0', '1 // 1'), 3) is None


def test_guarded_and_infeasible_paths():
    assert find_witness('def f(x):\n    d = 7 * x - 86415\n    if d == 0:\n        return 0\n    return 1 // d\n', 5) is None
    assert find_witness('def f(x):\n    if 2*x == 3:\n        return 1 // 0\n    return 0\n', 3) is None
    assert find_witness('def f(x,y):\n    if x + y == 1000 and x + y == 1001:\n        return 1 // 0\n    return 0\n', 3) is None


def test_earlier_failure_and_unsupported_path_still_require_replay():
    assert find_witness('def f(x):\n    a = 1 // 0\n    return 1 // (7*x - 86415)\n', 3) is None
    assert find_witness('def f(x):\n    a = external(x)\n    return 1 // (7*x - 86415)\n', 3) is None


def test_exact_solver_against_exhaustive_small_domains():
    rng = random.Random(42)
    domain = list(product(range(-4, 5), repeat=2))
    for _ in range(200):
        a, b, c = (rng.randint(-8, 8) for _ in range(3))
        if a == b == 0:
            continue
        rows = [(a,b,c),(-a,-b,-c)] + [tuple(rng.randint(-5,5) for _ in range(3)) for _ in range(3)]
        expected = {p for p in domain if all(i*p[0]+j*p[1]+k <= 0 for i,j,k in rows)}
        actual = solve(rows, 2, 4)
        assert bool(actual) == bool(expected)
        assert set(actual) <= expected
    for _ in range(200):
        rows = [(rng.randint(-8,8),0,rng.randint(-8,8)) for _ in range(3)]
        expected = {(x,) for x in range(-4,5) if all(a*x+c <= 0 for a,_,c in rows)}
        actual = solve(rows, 1, 4)
        assert bool(actual) == bool(expected)
        assert set(actual) <= expected


def test_guided_comparison_uses_unchanged_sample_baseline(monkeypatch):
    cases = [(f'def f(x):\n    d = 7*x - {7*n}\n    return 1 // d\n', 3) for n in (12345,23456,34567,45678)]
    guided = sum(find_witness(source, anchor) is not None for source,anchor in cases)
    monkeypatch.setattr('app.agent_runtime.deepresolve_path_witness.candidates', lambda *args: ())
    baseline = sum(find_witness(source, anchor) is not None for source,anchor in cases)
    assert guided == 4 and baseline == 0


def test_budget_exhaustion_keeps_existing_sampling(monkeypatch):
    monkeypatch.setattr('app.agent_runtime.deepresolve_affine.MAX_SOLVES', 0)
    assert find_witness('def f(x):\n    return 1 // x\n', 2)['inputs'] == [0]
