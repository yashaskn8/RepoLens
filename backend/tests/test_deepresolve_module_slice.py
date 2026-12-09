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
