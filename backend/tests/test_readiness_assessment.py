"""Tests for evidence-driven production readiness assessment, contract regressions, and production admission."""

from __future__ import annotations

from types import SimpleNamespace

from app.evaluation.execution import measure_engine
from app.evaluation.improvement.contract_regression import run_contract_regressions
from app.evaluation.readiness import assess_production_readiness
from app.services.source_review import causal_investigation_allowed


def _healthy_historical(engine_digest: str) -> dict:
    return {
        "passed": True,
        "observation_integrity": True,
        "true_positives": 9,
        "false_positives": 0,
        "confirmed_recall": 1.0,
        "hard_safety_violations": 0,
        "inference_attempts": 0,
        "engine_digest": engine_digest,
    }


def _healthy_graph() -> dict:
    return {
        "complete": True,
        "unresolved_graph_relationships": 0,
        "partial_extractions": 0,
        "static_resolution_ratio": 1.0,
    }


def test_single_verified_critical_defect_forces_no_go():
    digest = measure_engine()["engine"]
    inv = {
        "revision": "a" * 40,
        "hypotheses": [{
            "code": "ZERO_DIVISOR",
            "state": "VERIFIED_STATIC_DEFECT",
            "function": "update",
            "location": {"path": "progress.py", "start": 288},
            "condition": "Elapsed time can equal zero.",
        }],
        "disprovals": [],
        "coverage": {"pending_files": 0, "omitted_hypotheses": 0, "omitted_candidates": 0, "inventory_complete": True},
    }
    report = assess_production_readiness(
        investigations=[inv],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        require_production_enforcement=False,
        expected_engine_digest=digest,
    )
    assert report.decision == "NO-GO"
    assert report.summary_counts["confirmed_defects"] == 1
    assert any(b.code == "VERIFIED_CRITICAL_DEFECT" for b in report.blockers)
    assert report.top_improvements[0].code == "REMEDIATE_CONFIRMED_DEFECTS"


def test_readiness_distinguishes_all_five_buckets_and_blocks_stale_receipt():
    digest = measure_engine()["engine"]
    inv = {
        "revision": "a" * 40,
        "hypotheses": [
            {"code": "LARGE_INTEGER_ROUNDING", "state": "CONDITIONAL", "function": "f", "location": {"path": "a.py", "start": 10}},
            {"code": "POSSIBLE_EVALUATION_FAILURE", "state": "UNRESOLVED", "function": "g", "location": {"path": "a.py", "start": 20}},
        ],
        "disprovals": [
            {"code": "ZERO_DIVISOR", "location": {"path": "a.py", "start": 30, "symbol": "h"}, "assumption": "Guarded"},
        ],
        "coverage": {"pending_files": 2, "omitted_hypotheses": 0, "omitted_candidates": 0, "inventory_complete": True},
    }
    stale = _healthy_historical("0" * 64)
    report = assess_production_readiness(
        investigations=[inv],
        graph_coverage={"complete": False, "unresolved_graph_relationships": 3, "partial_extractions": 1, "static_resolution_ratio": 0.9},
        historical_gate=stale,
        require_production_enforcement=False,
        expected_engine_digest=digest,
    )
    assert report.decision == "NO-GO"
    assert report.summary_counts["confirmed_defects"] == 0
    assert report.summary_counts["suspected_defects"] == 1
    assert report.summary_counts["unresolved_risks"] == 2
    assert report.summary_counts["incomplete_verification"] >= 2
    assert report.summary_counts["verified_correctness"] == 1
    assert any(b.code == "STALE_HISTORICAL_RECEIPT" for b in report.blockers)


def test_readiness_grants_go_only_when_every_mandatory_gate_passes(monkeypatch):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: True)
    settings = SimpleNamespace(AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False, is_production=True)
    report = assess_production_readiness(
        investigations=[{
            "revision": "a" * 40,
            "hypotheses": [],
            "disprovals": [{"code": "ZERO_DIVISOR", "location": {"path": "x.py", "start": 5, "symbol": "ok"}, "assumption": "Guarded"}],
            "coverage": {"pending_files": 0, "omitted_hypotheses": 0, "omitted_candidates": 0, "inventory_complete": True},
        }],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        regression_receipt={"complete": True, "confirmed": 128, "false_confirmations": 0, "misses": 0, "mislocalized": 0, "execution": {"engine": digest}},
        development_receipt={"measured": {"fp": 0, "unsupported_confirmations": 0, "inference_attempts": 0}},
        settings=settings,
        require_production_enforcement=True,
        expected_engine_digest=digest,
    )
    assert report.decision == "GO"
    assert report.blockers == []
    assert all(report.gates.values())


def test_production_enforcement_missing_forces_no_go(monkeypatch):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: False)
    settings = SimpleNamespace(AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False, is_production=True)
    report = assess_production_readiness(
        investigations=[],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        settings=settings,
        require_production_enforcement=True,
        expected_engine_digest=digest,
    )
    assert report.decision == "NO-GO"
    assert any(b.code == "PRODUCTION_ENFORCEMENT_UNAVAILABLE" for b in report.blockers)


def test_causal_investigation_production_gate_requires_verified_isolation_and_deterministic_mode(monkeypatch):
    monkeypatch.setattr("app.ingestion.acquisition_boundary.acquisition_boundary_available", lambda _s: False)
    assert not causal_investigation_allowed(SimpleNamespace(
        DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=True, AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False,
    ))
    monkeypatch.setattr("app.ingestion.acquisition_boundary.acquisition_boundary_available", lambda _s: True)
    assert causal_investigation_allowed(SimpleNamespace(
        DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=True, AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False,
    ))
    assert not causal_investigation_allowed(SimpleNamespace(
        DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=True, AI_EXECUTION_MODE="HYBRID", LOCAL_LLM_ENABLED=False,
    ))
    assert not causal_investigation_allowed(SimpleNamespace(
        DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=True, AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=True,
    ))


def test_contract_differential_regressions_all_pass_with_zero_false_confirmations():
    receipt = run_contract_regressions()
    assert receipt["complete"] is True
    assert receipt["total_pairs"] == 16
    assert receipt["confirmed"] == 16
    assert receipt["false_confirmations"] == 0
    assert receipt["misses"] == 0
    assert receipt["missing_disprovals"] == 0
