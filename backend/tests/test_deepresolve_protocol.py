"""Protocol reasoning with trusted standard-library behavior oracles."""
import io
import sqlite3
import threading

import pytest

from app.agent_runtime.deepresolve_protocol import find_protocol_witness, valid_protocol_witness


@pytest.mark.parametrize('module,body,code', [
    ('io', ['r = io.StringIO()', 'r.close()', 'r.read()'], 'STREAM_CLOSED'),
    ('io', ['r = io.StringIO()', 'alias = r', 'alias.close()', 'r.getvalue()'], 'STREAM_CLOSED'),
    ('io', ['r = io.StringIO()', 'r.close()', 'r.close()'], None),
    ('io', ['r = io.StringIO()', 'r.read()'], None),
    ('io', ['r = io.StringIO()', 'other = io.StringIO()', 'other.close()', 'r.read()'], None),
    ('threading', ['r = threading.Lock()', 'r.release()'], 'LOCK_UNLOCKED_RELEASE'),
    ('threading', ['r = threading.Lock()', 'r.acquire()', 'r.acquire()'], 'LOCAL_LOCK_REACQUIRE'),
    ('threading', ['r = threading.Lock()', 'r.acquire()', 'r.release()', 'r.release()'], 'LOCK_UNLOCKED_RELEASE'),
    ('threading', ['r = threading.Lock()', 'r.acquire()', 'r.release()', 'r.acquire()'], None),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.execute("BEGIN")', 'r.execute("BEGIN")'], 'TRANSACTION_ALREADY_ACTIVE'),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.execute("ROLLBACK")'], 'TRANSACTION_NOT_ACTIVE'),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.execute("COMMIT")'], 'TRANSACTION_NOT_ACTIVE'),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.execute("BEGIN")', 'r.rollback()', 'r.execute("BEGIN")'], None),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.commit()'], None),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.close()', 'r.commit()'], 'CONNECTION_CLOSED'),
    ('sqlite3', ['r = sqlite3.connect(":memory:", isolation_level=None)', 'r.close()', 'r.close()'], None),
])
def test_protocol_cases(module, body, code):
    source = f'import {module}\ndef f():\n' + ''.join('    ' + line + '\n' for line in body)
    anchor = len(body) + 2
    result = find_protocol_witness(source, anchor)
    assert (result['code'] if result else None) == code
    if result:
        assert valid_protocol_witness(result, anchor, anchor)
        assert result == find_protocol_witness(source, anchor)


def test_conditional_alias_and_context_cleanup():
    source = 'import io as streams\ndef f(flag):\n    with streams.StringIO() as r:\n        alias = r\n    if flag:\n        alias.read()\n'
    w = find_protocol_witness(source, 6)
    assert w['inputs'] == [1] and w['state_line'] == 3
    assert valid_protocol_witness(w, 6, 6)
    assert not valid_protocol_witness({**w, 'state_line': 9}, 6, 6)
    assert not valid_protocol_witness({**w, 'dependency_lines': [5]}, 6, 6)


@pytest.mark.parametrize('source', [
    'import io\ndef f(io):\n    r = io.StringIO()\n    r.close()\n    r.read()\n',
    'import io\ndef f():\n    r = io.StringIO()\n    external(r)\n    r.close()\n    r.read()\n',
    'import io\ndef f():\n    r = io.StringIO()\n    r.close()\n    return 0\n    r.read()\n',
    'import io\ndef f():\n    r = io.StringIO()\n    r.close()\n    try:\n        r.read()\n    except ValueError:\n        pass\n    r.read()\n',
    'import sqlite3\ndef f():\n    r = sqlite3.connect(":memory:", isolation_level=None)\n    c = r.execute("BEGIN")\n    c.execute("BEGIN")\n',
    'import threading\ndef f():\n    r = threading.RLock()\n    r.acquire()\n    r.acquire()\n',
    'import sqlite3\ndef f():\n    r = sqlite3.connect("elsewhere.db")\n    r.close()\n    r.commit()\n',
    'import threading\ndef f():\n    r = threading.Lock()\n    r.acquire()\n    r.acquire(False)\n',
])
def test_unsupported_or_unreachable_abstains(source):
    assert find_protocol_witness(source, len(source.splitlines())) is None


def test_independent_standard_library_oracles():
    # Exercise only fixed test-owned in-memory objects, never repository source.
    stream = io.StringIO()
    stream.close()
    with pytest.raises(ValueError):
        stream.read()
    lock = threading.Lock()
    with pytest.raises(RuntimeError):
        lock.release()
    assert lock.acquire(False)
    assert not lock.acquire(False)  # no blocking test
    lock.release()
    connection = sqlite3.connect(':memory:', isolation_level=None)
    try:
        connection.execute('BEGIN')
        with pytest.raises(sqlite3.OperationalError):
            connection.execute('BEGIN')
        connection.rollback()
        with pytest.raises(sqlite3.OperationalError):
            connection.execute('COMMIT')
        connection.commit()  # idle method call is a no-op, unlike SQL COMMIT
    finally:
        connection.close()
    with pytest.raises(sqlite3.ProgrammingError):
        connection.commit()


def test_source_certificate_preserves_original_cause_verdict():
    import json
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = b'import io\ndef f():\n    r = io.StringIO()\n    r.close()\n    r.read()\n'
    snippet = '    r.read()'
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=5, end_line=5,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=5,
                               end_line=5, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other', source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 5, 5),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['conditional_failure']['code'] == 'STREAM_CLOSED'
    assert result['conditional_failure']['state_line'] == 4
    assert result['status'] == 'UNKNOWN' and result['root_cause'] is None
    assert 'STANDARD_LIBRARY_BINDINGS_ASSUMPTION' in result['limitations']


def test_multiline_operation_does_not_misattribute_failure():
    source = 'import io\ndef f():\n    r = io.StringIO()\n    r.close()\n    return (\n        r.read()\n    )\n'
    assert find_protocol_witness(source, 5) is None
    assert find_protocol_witness(source, 6) is None
