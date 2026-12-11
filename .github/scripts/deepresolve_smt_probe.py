"""Collect native outcomes for owned integer examples without changing solver limits."""

import ast
from collections import Counter
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch


def main(backend, report):
    sys.path.insert(0, backend)
    from app.agent_runtime import deepresolve_smt as smt
    from app.agent_runtime.deepresolve_smt import candidates
    import pytest

    previous_smt_setting = os.environ.get('REPOLENS_DEEPRESOLVE_SMT')
    os.environ['REPOLENS_DEEPRESOLVE_SMT'] = '1'
    examples = [('availability', 'def f(x):\n    return 1 // (x - 2)\n', 2, 100, 2)]
    for value in (-20965, 20965):
        quotient, remainder = divmod(value, -17)
        source = (f'def f(x):\n    rem = x % -17\n    if x // -17 == {quotient}:\n'
                  f'        assert rem != {remainder}\n')
        examples.append((f'signed-{value}', source, 4, 100_000, value))

    evidence = {}
    repeats = 40
    for name, source, line, bound, expected in examples:
        function = ast.parse(source).body[0]
        outcomes = Counter()
        misses = Counter()
        matched = 0
        for _ in range(repeats):
            trace = []
            models = candidates(function, ['x'], line, bound, on_engine=lambda event, count: trace.append(event))
            outcomes.update(trace)
            if models == ((expected,),):
                matched += 1
            else:
                misses.update(trace)
        evidence[name] = {'attempts': repeats, 'matched': matched, 'outcomes': outcomes, 'miss_outcomes': misses}
    if previous_smt_setting is None:
        del os.environ['REPOLENS_DEEPRESOLVE_SMT']
    else:
        os.environ['REPOLENS_DEEPRESOLVE_SMT'] = previous_smt_setting
    pytest_traces = []

    def trace_candidates(fn, names, anchor, bound, *, on_engine=None):
        events = []

        def record(event, count):
            events.append(event)
            if on_engine is not None:
                on_engine(event, count)

        models = candidates(fn, names, anchor, bound, on_engine=record)
        if os.environ.get('PYTEST_CURRENT_TEST', '').split('::')[-1].startswith((
            'test_negative_divisor_translation_matches_python', 'test_divmod_rare_conditions'
        )):
            pytest_traces.append({'case': os.environ['PYTEST_CURRENT_TEST'].split('::')[-1], 'anchor': anchor,
                                  'bound': bound, 'models': len(models), 'events': events})
        return models

    xml = Path(report).with_name('smt-focused.xml')
    with patch.object(smt, 'candidates', trace_candidates):
        status = pytest.main(['-q', 'tests/test_deepresolve_smt.py', f'--junitxml={xml}'])
    Path(report).write_text(json.dumps({'standalone': evidence, 'pytest_status': int(status),
                                       'pytest_traces': pytest_traces}, indent=2) + '\n', encoding='utf-8')
    return int(bool(status) or any(result['matched'] != repeats for result in evidence.values()))


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
