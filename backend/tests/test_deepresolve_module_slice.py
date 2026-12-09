from app.agent_runtime.deepresolve_module_slice import cross_module_slice


FILES = {
    'main.py': b'from helper import inc as change\ndef calculate(a, b):\n    first = change(a)\n    second = change(b)\n    return second\n',
    'helper.py': b'def inc(x):\n    y = x + 1\n    return y\n',
}


def slice_at(files=FILES, entry='main.py', line=5):
    return cross_module_slice(entry, line, load=files.get, exists=files.__contains__)


def test_cross_module_context_and_excluded_unrelated_call():
    result = slice_at()
    assert result is not None
    assert set(result['files']) == set(FILES)
    assert {'file_path': 'helper.py', 'line': 2, 'context': [['main.py', 4, 13]]} in result['sites']
    assert not any(s['line'] == 3 and s['file_path'] == 'main.py' for s in result['sites'])
    assert result == slice_at(dict(reversed(list(FILES.items()))))


def test_distinct_call_contexts_and_module_alias():
    files = {**FILES, 'main.py': b'import helper as h\ndef calculate(a, b):\n    first = h.inc(a)\n    second = h.inc(b)\n    return first + second\n'}
    sites = slice_at(files)['sites']
    assert {'file_path': 'helper.py', 'line': 2, 'context': [['main.py', 3, 12]]} in sites
    assert {'file_path': 'helper.py', 'line': 2, 'context': [['main.py', 4, 13]]} in sites


def test_relative_import_and_package_initializer():
    files = {'pkg/main.py': FILES['main.py'].replace(b'from helper', b'from .helper'),
             'pkg/helper.py': FILES['helper.py'], 'pkg/__init__.py': b''}
    result = slice_at(files, 'pkg/main.py')
    assert result is not None and 'pkg/helper.py' in result['files']
    assert not slice_at({**files, 'pkg/__init__.py': b'unknown()'}, 'pkg/main.py')
    assert not slice_at({**files, 'pkg.py': b''}, 'pkg/main.py')


def test_ambiguous_missing_and_shadowed_imports_abstain():
    assert not slice_at({**FILES, 'helper/__init__.py': b''})
    assert not slice_at({'main.py': FILES['main.py']})
    assert not slice_at({**FILES, 'main.py': FILES['main.py'].replace(b'first = change(a)', b'change = a')})
    assert not slice_at({**FILES, 'helper.py': b'def inc(x):\n    return inc(x)\n'})
    assert not slice_at({**FILES, 'helper.py': b'@unknown\ndef inc(x):\n    return x\n'})


def test_bounds_and_dynamic_dispatch_abstain(monkeypatch):
    assert not slice_at({**FILES, 'helper.py': b'x' * 65537})
    assert not slice_at({**FILES, 'helper.py': b'def inc(x):\n    return x.method()\n'})
    monkeypatch.setattr('app.agent_runtime.deepresolve_module_slice.MAX_LOOKUPS', 1)
    assert not slice_at()


def test_certificate_rejects_bad_path_context_and_digest():
    from copy import deepcopy
    from app.agent_runtime.deepresolve_module_slice import validate_certificate
    result = slice_at()
    digest = result['files']['main.py']['sha256']
    assert validate_certificate(result, 'main.py', 5, digest)
    assert not validate_certificate(result, 'main.py', 5, '0' * 64)
    bad = deepcopy(result)
    bad['sites'][0]['context'] = [['main.py', 2, 0]]
    assert not validate_certificate(bad, 'main.py', 5, digest)
    bad = deepcopy(result)
    bad['sites'][0]['file_path'] = '../other.py'
    assert not validate_certificate(bad, 'main.py', 5, digest)


def test_cross_module_branch_definitions_and_control_dependencies():
    files = {'main.py': b'from helper import choose\ndef f(x):\n    y = choose(x)\n    return y\n',
             'helper.py': b'def choose(x):\n    if x > 0:\n        y = x + 1\n    else:\n        y = x - 1\n    return y\n'}
    result = slice_at(files, line=4)
    assert result['control_flow'] == 'BOUNDED_BRANCH_UNION'
    assert {s['line'] for s in result['sites'] if s['file_path'] == 'helper.py'} == {2, 3, 5, 6}
    from app.agent_runtime.deepresolve_module_slice import validate_certificate
    assert validate_certificate(result, 'main.py', 4, result['files']['main.py']['sha256'])
    assert not validate_certificate({**result, 'control_flow': 'EXACT_RUNTIME_PATH'}, 'main.py', 4, result['files']['main.py']['sha256'])


def test_early_return_excludes_later_definition_on_that_path():
    files = {'main.py': b'from helper import inc\ndef f(x):\n    if x:\n        return inc(x)\n    y = inc(x)\n    return y\n',
             'helper.py': FILES['helper.py']}
    result = slice_at(files, line=6)
    assert result['control_flow'] == 'BOUNDED_BRANCH_UNION'
    assert {s['line'] for s in result['sites'] if s['file_path'] == 'main.py'} == {1, 3, 5, 6}
    assert all(s['context'] == [['main.py', 5, 8]] for s in result['sites'] if s['file_path'] == 'helper.py')
    result = slice_at(files, line=4)
    assert {s['line'] for s in result['sites'] if s['file_path'] == 'main.py'} == {1, 3, 4}


def test_callee_early_returns_preserve_both_return_dependencies():
    files = {'main.py': b'from helper import inc\ndef f(x):\n    return inc(x)\n',
             'helper.py': b'def inc(x):\n    if x:\n        return x + 1\n    return x - 1\n'}
    result = slice_at(files, line=3)
    assert {s['line'] for s in result['sites'] if s['file_path'] == 'helper.py'} == {2, 3, 4}


def test_branch_condition_call_records_its_own_context():
    files = {'main.py': b'from helper import inc\ndef f(x):\n    if inc(x) > 0:\n        y = 1\n    else:\n        y = 2\n    return y\n', 'helper.py': FILES['helper.py']}
    result = slice_at(files, line=7)
    assert {s['line'] for s in result['sites'] if s['file_path'] == 'main.py'} == {1, 3, 4, 6, 7}
    assert all(s['context'] == [['main.py', 3, 7]] for s in result['sites'] if s['file_path'] == 'helper.py')


def test_unbound_branch_and_unsupported_branch_abstain():
    entry = b'from helper import inc\ndef f(x):\n    return inc(x)\n'
    for helper in (b'def inc(x):\n    if x:\n        y = 1\n    return y\n',
                   b'def inc(x):\n    if x:\n        return 1\n    return unknown(x)\n',
                   b'def inc(x):\n    if x:\n        return 1\n    pass\n'):
        assert not slice_at({'main.py': entry, 'helper.py': helper}, line=3)


def test_cross_module_branch_budget_abstains(monkeypatch):
    monkeypatch.setattr('app.agent_runtime.deepresolve_module_slice.MAX_BRANCH_STATES', 1)
    files = {'main.py': b'from helper import inc\ndef f(x):\n    return inc(x)\n',
             'helper.py': b'def inc(x):\n    if x:\n        return 1\n    return 2\n'}
    assert not slice_at(files, line=3)
