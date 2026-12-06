"""Contracts for the synthetic adaptive runtime benchmark harness."""

import json

import pytest

from app.cli.adaptive_runtime_benchmark import (
    CLASSIFICATION,
    run_benchmark,
)


def test_synthetic_runtime_benchmark_is_signed_consistent_and_labels_limits(tmp_path):
    result = run_benchmark(tmp_path / "out", repetitions=1)

    assert result["classification"] == CLASSIFICATION
    assert result["accuracy_measured"] is False
    assert result["independent_validation"] is False
    assert result["signing_authority"] == "EPHEMERAL_TEST_KEYS_NOT_PERSISTED"
    assert result["registry"]["version"] == 1
    assert result["registry"]["cycle_before_activation"] == "awaiting_signed_approval"
    assert result["registry"]["cycle_after_activation"] == "active"
    assert result["analysis"]["active_version"]["coverage"]["complete"] is True
    assert result["analysis"]["active_version"]["facts"] == 3
    assert result["analysis"]["reports_differ_only_by_advisories"] is True
    assert result["semantic_cache"]["cold"]["hits"] == 0
    assert result["semantic_cache"]["cold"]["misses"] == 3
    assert result["semantic_cache"]["warm"]["hits"] == 3
    assert result["semantic_cache"]["warm"]["misses"] == 0
    assert result["semantic_cache"]["equivalent_reports"] is True
    assert result["scan_bridge"]["no_cache"]["statuses"] == ["completed"]
    assert result["scan_bridge"]["cache"]["statuses"] == ["completed"]
    assert result["scan_bridge"]["output_consistent"] is True
    assert result["scan_bridge"]["disabled"]["status"] == "disabled"

    report_path = tmp_path / "out" / "adaptive_runtime_benchmark.json"
    stored = json.loads(report_path.read_text(encoding="utf-8"))
    assert stored == result

    with pytest.raises(ValueError, match="repetitions"):
        run_benchmark(tmp_path / "invalid", repetitions=0)
