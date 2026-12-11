"""Collect native outcomes for owned integer examples without changing solver limits."""

import ast
from collections import Counter
import json
import os
from pathlib import Path
import sys


def main(backend, report):
    sys.path.insert(0, backend)
    from app.agent_runtime.deepresolve_smt import candidates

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
    Path(report).write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    return int(any(result['matched'] != repeats for result in evidence.values()))


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
