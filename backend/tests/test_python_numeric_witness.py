"""Numerical witness tests: no repository function execution."""
import ast

import pytest

from app.analysis.python_correctness import python_correctness_findings


SOURCE = """from math import log
UNITS = (' small', ' medium', ' large')
def display(x, precision='%.1f'):
    radix = 1000
    n = abs(float(x))
    if n < radix:
        return 'small'
    step = int(min(log(n, radix), len(UNITS)))
    out = precision % (n / (radix ** step)) + UNITS[step - 1]
    return out
"""


def rules(source):
    return [f for f in python_correctness_findings('formatting.py', ast.parse(source))
            if f.rule_id == 'ROUNDING_UNIT_BOUNDARY']


def test_boundary_witness_is_concrete_and_source_localized():
    finding, = rules(SOURCE)
    assert finding.evidence.start_line == 9
    assert '999999' in finding.description and '1000.0' in finding.description


@pytest.mark.parametrize('source', [
    SOURCE.replace('%.1f', '%.6f'),
    SOURCE.replace("(' small', ' medium', ' large')", "(' small',)"),
    SOURCE.replace('return out', "return 'normalized'"),
    SOURCE.replace('return out', "if n > 1:\n        return 'normalized'\n    return out"),
    SOURCE.replace('step = int', 'step = custom'),
    SOURCE.replace('n = abs(float(x))', 'n = abs(float(x))\n    precision = unknown()'),
    SOURCE.replace('from math import log', 'from somewhere import log'),
])
def test_unsupported_or_nonboundary_cases_abstain(source):
    assert rules(source) == []
