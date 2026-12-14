import ast
import io
from textwrap import dedent

import pytest

from app.agent_runtime.deepresolve_guard_proof import guard_proofs
from app.agent_runtime.deepresolve_protocol import (
    find_protocol_witness,
    valid_protocol_witness,
)


def proofs(source, helpers=None, *, entry="caller.py"):
    raw = dedent(source).strip().encode()
    files = {entry: raw, **(helpers or {})}
    tree = ast.parse(raw)
    return guard_proofs(entry, tree, load=files.get, exists=files.__contains__)


def test_closed_slice_proves_guarded_integer_operation_after_unrelated_code():
    result, = proofs("""
        import logging

        def average(items: list[int], total: int):
            logging.info("calculating")
            count = len(items)
            return total / count if count > 0 else 0
    """)
    assert result.code == "ZERO_DIVISOR"
    assert result.line == 6
    assert {(item.path, item.line) for item in result.support} == {("caller.py", 5), ("caller.py", 6)}


@pytest.mark.parametrize("body,code", [
    ("if not isinstance(row, dict) or 'name' not in row:\n            return None\n        return row['name']",
     "MISSING_MAPPING_KEY"),
    ("if not isinstance(row, (list, tuple)) or len(row) <= 1:\n            return None\n        return row[1]",
     "INDEX_OUT_OF_RANGE"),
    ("if len(row) < 2:\n            return None\n        return row[-2]", "INDEX_OUT_OF_RANGE"),
])
def test_early_exit_preserves_collection_guard(body, code):
    result, = proofs(f"\n    def read(row):\n        {body}\n")
    assert result.code == code
    assert "stable" in result.assumption.lower()


def test_imported_value_slice_cites_matching_call_and_helper_definition():
    result, = proofs("""
        from helper import tally as count_items
        def mean(items, total):
            count = count_items(items)
            if count == 0:
                return 0
            return total / count
    """, {"helper.py": b"def tally(items):\n    return len(items)\n"})
    assert result.code == "ZERO_DIVISOR"
    assert {(item.path, item.line) for item in result.support} == {
        ("caller.py", 1), ("caller.py", 3), ("caller.py", 4), ("helper.py", 2)
    }


@pytest.mark.parametrize("source", [
    """
    def read(row):
        if not isinstance(row, dict) or 'name' not in row:
            return None
        change(row)
        return row['name']
    """,
    """
    def average(items, total):
        count = len(items)
        if count == 0:
            return 0
        count = replacement()
        return total / count
    """,
    """
    def read(row):
        if isinstance(row, dict) or 'name' in row:
            return row['name']
    """,
    """
    len = replacement
    def average(items, total):
        count = len(items)
        return total / count if count > 0 else 0
    """,
    """
    def read(row):
        if 'name' in row and remove_key(row):
            return row['name']
    """,
    """
    def average(items):
        count = len(items)
        return (count := 0) / count if count else 0
    """,
])
def test_missing_or_invalidated_proof_abstains(source):
    assert not proofs(source)


def test_ambiguous_or_impure_helpers_abstain():
    source = """
    from helper import tally
    def mean(items, total):
        count = tally(items)
        return total / count if count else 0
    """
    good = b"def tally(items):\n    return len(items)\n"
    assert not proofs(source, {"helper.py": b"def tally(items):\n    touch(items)\n    return len(items)\n"})
    assert not proofs(source, {"helper.py": good, "helper/__init__.py": good})


def test_buffer_flush_records_its_underlying_resource_and_close_order():
    source = dedent("""
        import io
        def save():
            sink = io.BytesIO()
            output = io.BufferedWriter(sink)
            alias = sink
            try:
                output.write(b"a")
                alias.close()
            finally:
                output.flush()
    """).strip()
    witness = find_protocol_witness(source, 10)
    assert valid_protocol_witness(witness, 10, 10)
    assert witness["code"] == "DEPENDENT_STREAM_FINALIZATION_ORDER"
    assert witness["dependency_lines"] == [3, 4, 7, 8]
    assert find_protocol_witness(source.replace("alias.close()", "pass"), 10) is None
    assert find_protocol_witness(source.replace("alias = sink", "alias = find_other()"), 10) is None

    with io.BytesIO() as sink, io.BufferedWriter(sink) as output:
        output.write(b"a")
        sink.close()
        with pytest.raises(ValueError, match="closed"):
            output.flush()
