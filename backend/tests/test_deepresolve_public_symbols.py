import pytest

from app.benchmarks.deepresolve_public_symbols import CASES, evaluate, rank_location


def test_line_location_metric_and_cutoff():
    candidates = [{"file_path": "a.py", "start_line": 5, "end_line": 10}]
    assert rank_location(candidates, "a.py", 10) == 1
    assert rank_location(candidates, "a.py", 11) is None
    assert rank_location(candidates * 20 + [{"file_path": "b.py", "start_line": 1, "end_line": 2}], "b.py", 1) is None


def test_frozen_inventory_and_wrong_revision():
    assert sum(len(cases) for _, _, cases in CASES.values()) == 8
    with pytest.raises(ValueError, match="revision mismatch"):
        evaluate(None, name="humanize", tenant="t", repository_url="wrong", revision="a" * 40, scan_id="s")
