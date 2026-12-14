import ast
from textwrap import dedent

import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness


def analyze(source, target):
    source = dedent(source).strip()
    anchor = next(line for line, text in enumerate(source.splitlines(), 1) if target in text)
    stages, reasons = [], []
    witness = find_witness(source, anchor, scoped_tree=ast.parse(source), on_stage=stages.append,
                           on_unsupported=reasons.append)
    return witness, anchor, stages, reasons


def test_suffix_iteration_target_is_local_to_comprehension():
    source = """
        def scale(x: int):
            y = 1 / (x - 2)
            return [x for x in range(3)]
    """
    witness, anchor, _, reasons = analyze(source, "y =")
    assert witness and witness["inputs"] == [2] and not reasons
    assert not analyze(source.replace("[x for", "[(y := x) for"), "y =")[0]


def test_replay_keeps_original_location_in_mixed_module():
    witness, anchor, stages, reasons = analyze("""
        from __future__ import annotations
        import logging
        marker = logging.getLogger(__name__)
        def unrelated(option=make_default()):
            return option
        def ratio(count: int) -> float:
            divisor: int = count - 9
            return 12 / divisor
    """, "return 12")
    assert valid_witness(witness, anchor, 8)
    assert witness["inputs"] == [9]
    assert witness["dependency_lines"] == [7]
    assert stages == ["SCOPE_RESOLVED", "DEPENDENCIES_SLICED", "SEMANTICALLY_MODELED",
                      "PATH_EXPLORED", "ANCHOR_REACHED", "PATH_COMPLETED", "WITNESS_GENERATED", "WITNESS_REPLAYED"]
    assert reasons == []


@pytest.mark.parametrize(("declaration", "body", "reason"), [
    ("import tools as range", "for i in range(x):\n        return 1 / 0",
     "PYTHON_PATH_REQUIRED_BINDING_UNRESOLVED"),
    ("from module import *", "for i in range(x):\n        return 1 / 0",
     "PYTHON_PATH_REQUIRED_BINDING_UNRESOLVED"),
    ("denominator = helper()", "return x / denominator", "PYTHON_PATH_GLOBAL_BINDING_UNSUPPORTED"),
    ("globals()['calculate'] = replacement", "return x / 1", "PYTHON_PATH_DYNAMIC_NAMESPACE_UNSUPPORTED"),
    ("", "global count\n    return x / count", "PYTHON_PATH_SCOPE_EFFECT_UNSUPPORTED"),
])
def test_relevant_module_dependencies_abstain(declaration, body, reason):
    witness, _, stages, reasons = analyze(f"{declaration}\ndef calculate(x):\n    {body}", "return")
    assert witness is None
    assert "SEMANTICALLY_MODELED" not in stages
    assert reasons == [reason]


@pytest.mark.parametrize("header", ["@dynamic\ndef calculate(x):", "def calculate(x=read()):",
                                   "def calculate(x: custom()) -> int:"])
def test_dynamic_function_entry_abstains(header):
    witness, _, stages, reasons = analyze(f"{header}\n    return 1 / x", "return")
    assert witness is None
    assert stages == ["SCOPE_RESOLVED"]
    assert reasons


def test_later_class_does_not_change_earlier_closed_integer_operation():
    source = "def quotient(x: int) -> int:\n    return 7 % x\n"
    later = "class Display:\n    pass\n"
    witness, anchor, _, reasons = analyze(source + later, "return")
    assert not reasons and valid_witness(witness, anchor, 4)
    assert witness["inputs"] == [0]
    assert analyze(source.replace("7 % x", "7 % x if x else 0") + later, "return")[0] is None
    for invalid in (later + source, source + "int = other", source + "quotient = other",
                    source + "globals()['int'] = other", source.replace("7 % x", "len([]) % x") + later):
        witness, _, _, reasons = analyze(invalid, "return")
        assert witness is None and reasons


def test_supported_path_handles_dictionary_guard_and_negative_index():
    witness, anchor, stages, _ = analyze("""
        import logging
        def values(index: int):
            row = {"items": 1}
            if "items" not in row:
                return 0
            return (row["items"], 2)[index - 4]
    """, "return (row")
    assert valid_witness(witness, anchor, 6)
    assert witness["code"] == "INDEX_OUT_OF_RANGE"
    assert witness["inputs"][0] - 4 < -2 or witness["inputs"][0] - 4 >= 2
    assert "ANCHOR_REACHED" in stages


def test_guarded_path_is_explored_without_claiming_a_witness():
    witness, _, stages, reasons = analyze("""
        import logging
        def ratio(n):
            return 1 / n if n else 0
    """, "return")
    assert witness is None
    assert "ANCHOR_REACHED" in stages
    assert "WITNESS_REPLAYED" not in stages
    assert reasons == []


def test_later_independent_call_does_not_block_replay_at_the_anchor():
    witness, anchor, stages, reasons = analyze("""
        import logging
        def ratio(n):
            result = 5 / (n - 4)
            logging.info(result)
            return result
    """, "result =")
    assert valid_witness(witness, anchor, 5)
    assert witness["inputs"] == [4]
    assert reasons == []
    assert "DEPENDENCIES_SLICED" in stages


def test_later_assignment_cannot_be_removed_from_lexical_scope():
    witness, anchor, stages, reasons = analyze("""
        def ratio(n):
            result = 5 / divisor
            divisor = n
            return result
    """, "result =")
    assert valid_witness(witness, anchor, 4)
    assert witness["code"] == "UNBOUND_LOCAL"
    assert "SEMANTICALLY_MODELED" in stages
    assert reasons == []


def test_class_scope_resolution_does_not_imply_object_modeling():
    witness, _, stages, reasons = analyze("""
        class Reader:
            def compute(self):
                return 1 / self.count
    """, "self.count")
    assert witness is None
    assert stages == ["SCOPE_RESOLVED"]
    assert reasons == ["PYTHON_PATH_METHOD_SCOPE_UNSUPPORTED"]
