from datetime import timedelta

import pytest

from app.agent_runtime.deepresolve_numeric_witness import (
    numeric_witnesses,
    valid_numeric_witness,
)

FORMATTING = '''import math
def display(quantity: float, places=3):
    if quantity <= 0:
        return "zero"
    scale = math.floor(math.log10(quantity))
    return format(quantity, ".%if" % (places - scale))
'''

BOUNDARY = '''def bucket(number, binary=False):
    radix = 1024 if binary else 1000
    narrowed = float(number)
    for i, label in enumerate(("a", "b", "c", "d", "e", "f", "g", "h", "i"), 1):
        if narrowed < radix ** i:
            return label
    return "large"
'''

DURATION = '''from datetime import timedelta as Duration
def split(value):
    if not isinstance(value, Duration):
        return None
    seconds = abs(value.seconds)
    days = abs(value.days)
    return days, seconds
'''


def test_invalid_precision_has_primitive_input_witness():
    witnesses, _ = numeric_witnesses(FORMATTING)
    witness, = witnesses
    assert (witness['code'], witness['line'], witness['function']) == ('NEGATIVE_FORMAT_PRECISION', 6, 'display')
    assert witness['precision'] < 0
    assert 5 in witness['dependency_lines']
    assert valid_numeric_witness(witness, 6)
    assert not valid_numeric_witness({**witness, 'precision': 0}, 6)
    with pytest.raises(ValueError):
        format(1, f".{witness['precision']}f")


def test_rerouted_primitive_precision_is_safe():
    fixed = FORMATTING.replace('places - scale', 'max(0, places - scale)')
    assert numeric_witnesses(fixed)[0] == []
    shadowed = FORMATTING.replace('    if quantity', '    format = other\n    if quantity')
    assert numeric_witnesses(shadowed)[0] == []
    guarded = FORMATTING.replace('    return format', '    if places < scale:\n        return "guarded"\n    return format')
    assert numeric_witnesses(guarded)[0] == []


def test_exact_integer_float_conversion_changes_reachable_comparison():
    witness, = numeric_witnesses(BOUNDARY)[0]
    assert (witness['code'], witness['line'], witness['comparison_line']) == ('LARGE_INTEGER_ROUNDING', 3, 5)
    assert witness['observed_branch'] != witness['exact_branch']
    assert numeric_witnesses(BOUNDARY.replace('float(number)', 'number'))[0] == []
    assert numeric_witnesses(BOUNDARY.replace('narrowed < radix', 'number < radix'))[0] == []


def test_temporal_components_are_not_independent_magnitudes():
    witness, = numeric_witnesses(DURATION)[0]
    assert (witness['code'], witness['line'], witness['dependency_lines']) == (
        'NEGATIVE_TIMEDELTA_NORMALIZATION', 5, [3, 6],
    )
    value = timedelta(seconds=witness['input_seconds'])
    assert (abs(value.days), abs(value.seconds)) != (abs(value).days, abs(value).seconds)
    fixed = DURATION.replace('    seconds', '    value = abs(value)\n    seconds')
    assert numeric_witnesses(fixed)[0] == []
    assert numeric_witnesses(DURATION.replace('    days =', '    return seconds\n    days ='))[0] == []


def test_unknown_function_side_effect_blocks_path_replay():
    assert numeric_witnesses(FORMATTING.replace('    scale =', '    external()\n    scale ='))[0] == []
    assert numeric_witnesses(FORMATTING.replace('import math', 'import math\nmath.floor = external'))[0] == []
    assert numeric_witnesses(FORMATTING.replace('import math', 'from unknown import *\nimport math'))[0] == []
    assert numeric_witnesses(FORMATTING.replace('import math', 'import math\nif True:\n    from other import format'))[0] == []


def test_witness_marks_unsampled_defaults_without_disclosing_source_literals():
    source = FORMATTING.replace('places=3', 'places=3, prefix="default label"')
    witness, = numeric_witnesses(source)[0]
    assert witness['inputs'][-1] == {'use_declared_default': True}


def test_irrelevant_casts_do_not_exhaust_budget_for_reachable_formatting():
    decoys = ''.join(f'def route_{n}(value):\n    converted = float(value)\n'
                     '    if converted < 5:\n        return 0\n    return 1\n' for n in range(14))
    source = decoys + FORMATTING
    findings, dispositions = numeric_witnesses(source)
    assert any(item['code'] == 'NEGATIVE_FORMAT_PRECISION' for item in findings)
    assert any(item['state'] == 'BUDGET_LIMIT' for item in dispositions)
