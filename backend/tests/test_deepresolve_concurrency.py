from copy import deepcopy

import pytest

from app.agent_runtime.deepresolve_concurrency import find_concurrency_witness, valid_concurrency_witness

SOURCE = '''import threading as th
def left(a, b):
    a.acquire()
    b.acquire()
    b.release()
    a.release()
def right(a, b):
    b.acquire()
    a.acquire()
    a.release()
    b.release()
def start():
    a = th.Lock()
    b = th.Lock()
    t = th.Thread(target=left, args=(a, b))
    u = th.Thread(target=right, args=(a, b))
    t.start()
    u.start()
    t.join()
    u.join()
'''


def test_possible_cycle_has_replayable_schedule():
    w = find_concurrency_witness(SOURCE, 4)
    assert w['code'] == 'TWO_WORKER_LOCK_CYCLE'
    assert w['schedule'] == [0, 1] and w['blocked_lines'] == [4, 9]
    assert valid_concurrency_witness(w, 4, 20)
    assert find_concurrency_witness(SOURCE, 9)['blocked_lines'] == [4, 9]
    assert find_concurrency_witness(SOURCE, 3) is None
    assert w == find_concurrency_witness(SOURCE, 4)


def test_consistent_order_and_argument_rebinding_exclude_cycle():
    swapped = SOURCE.replace('target=right, args=(a, b)', 'target=right, args=(b, a)')
    assert find_concurrency_witness(swapped, 4) is None


@pytest.mark.parametrize("reorder", [False, True])
def test_causal_engine_records_bounded_scheduler_outcome(reorder):
    from app.services.causal_investigation import CausalInvestigation, _python
    from app.services.source_review import SourceReference

    source = SOURCE.replace("target=right, args=(a, b)", "target=right, args=(b, a)") if reorder else SOURCE
    location = SourceReference(path="workers.py", language="python", start=1, end=len(source.splitlines()),
                               blob="a" * 40, sha256="b" * 64, projection="c" * 64)
    report = CausalInvestigation(investigation_id="fixture", revision="d" * 40)
    _python(location, source.encode(), report)
    assert any(engine.engine == "PYTHON_LOCK_SCHEDULE" and engine.status == "EXECUTED" for engine in report.engines)
    if reorder:
        assert not report.hypotheses
    else:
        hypothesis, = report.hypotheses
        assert hypothesis.state == "CONDITIONAL"
        assert hypothesis.dependency_lines == [4, 9]
        assert valid_concurrency_witness(hypothesis.witness, hypothesis.location.start, location.end)


@pytest.mark.parametrize('source', [
    SOURCE.replace('    b = th.Lock()', '    b = a'),
    SOURCE.replace('    u.start()\n    t.join()', '    t.join()\n    u.start()'),
    SOURCE.replace('    a.release()\ndef right', '    b.release()\ndef right'),
    SOURCE.replace('    b.acquire()\n    a.acquire()', '    b.acquire(False)\n    a.acquire()'),
    SOURCE.replace('    t.start()', '    external(t)'),
    SOURCE.replace('target=right', 'target=left'),
    SOURCE.replace('    b.acquire()\n    a.acquire()', '    external()\n    a.acquire()'),
    SOURCE.replace('    a = th.Lock()', '    a = th.RLock()'),
])
def test_unsupported_topology_abstains(source):
    assert find_concurrency_witness(source, 4) is None


def test_certificate_replays_lock_ownership_and_rejects_tampering():
    w = find_concurrency_witness(SOURCE, 4)
    for fields in ({'schedule': [0, 0, 1]}, {'schedule': [True, 1]}, {'blocked_lines': [3, 9]}, {'launcher_lines': [1]*8}):
        assert not valid_concurrency_witness({**w, **fields}, 4, 20)
    other = deepcopy(w)
    other['workers'][1][0]['lock'] = 0
    assert not valid_concurrency_witness(other, 4, 20)


def test_budget_abstains(monkeypatch):
    monkeypatch.setattr('app.agent_runtime.deepresolve_concurrency.MAX_STATES', 1)
    assert find_concurrency_witness(SOURCE, 4) is None


def test_schedule_search_against_independent_interleaving_oracle():
    from itertools import combinations, product
    from app.agent_runtime.deepresolve_concurrency import search

    # Six different balanced sequences for each worker, fixed small domain.
    orders = [('a0', 'r0', 'a1', 'r1'), ('a1', 'r1', 'a0', 'r0'),
              ('a0', 'a1', 'r0', 'r1'), ('a0', 'a1', 'r1', 'r0'),
              ('a1', 'a0', 'r0', 'r1'), ('a1', 'a0', 'r1', 'r0')]
    for left, right in product(orders, repeat=2):
        actions = (left, right)
        workers = [[{'op': 'acquire' if op[0] == 'a' else 'release', 'lock': int(op[1]),
                     'line': i+1+10*t} for i, op in enumerate(row)] for t, row in enumerate(actions)]
        expected = set()
        for first in combinations(range(8), 4):
            indices, owned = [0, 0], [set(), set()]
            for i in range(8):
                waiting = [indices[t] < 4 and actions[t][indices[t]][0] == 'a'
                           and int(actions[t][indices[t]][1]) in owned[1-t] for t in (0, 1)]
                if all(waiting):
                    expected.update((indices[0]+1, indices[1]+11))
                    break
                t = int(i not in first)
                op = actions[t][indices[t]]
                lock = int(op[1])
                if op[0] == 'a':
                    if lock in owned[1-t]:
                        break
                    owned[t].add(lock)
                else:
                    owned[t].remove(lock)
                indices[t] += 1
        assert {line for line in (1, 2, 3, 4, 11, 12, 13, 14) if search(workers, line)} == expected


def test_attested_schedule_does_not_promote_cause():
    import json
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_projection import Location
    from app.agent_runtime.deepresolve_source_proof import build_proof, apply_proof, digest

    source = SOURCE.encode()
    snippet = SOURCE.splitlines()[3]
    notes = json.dumps(dict(schema_version='repository-evidence/1.0', commit_sha='a'*40,
                            file_path='a.py', start_line=4, end_line=4,
                            file_sha256=digest(source), snippet_sha256=digest(snippet.encode())))
    evidence = SimpleNamespace(id='e', context_notes=notes, file_path='a.py', start_line=4,
                               end_line=4, code_snippet=snippet)
    proof = build_proof(source, evidence, revision='a'*40, detector_kind='other', source_tool='other', detector_id='other')
    expected = {key: proof[key] for key in ('evidence_id', 'snippet_digest', 'context_digest')}
    result = {'status': 'UNKNOWN', 'root_cause': None, 'limitations': []}
    apply_proof(result, proof, expected=expected, location=Location('a.py', 4, 4),
                detector_kind='other', source_tool='other', detector_id='other', rule_id='other',
                finding_ref='f', evidence_ref='e')
    assert result['concurrency_witness']['blocked_lines'] == [4, 9]
    assert result['root_cause'] is None and result['status'] == 'UNKNOWN'
    assert 'CONDITIONAL_SCHEDULE_ONLY' in result['limitations']
