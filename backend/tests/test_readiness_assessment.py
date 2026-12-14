"""Adversarial and functional tests for fail-closed production readiness assessment."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.evaluation.execution import measure_engine
from app.evaluation.improvement.contract_regression import run_contract_regressions
from app.evaluation.improvement.digest import canonical_digest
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


def _healthy_regression(engine_digest: str) -> dict:
    body = {
        "schema": "semantic-regress/1",
        "execution": {"engine": engine_digest},
        "complete": True,
        "confirmed": 128,
        "false_confirmations": 0,
        "misses": 0,
        "mislocalized": 0,
    }
    return {**body, "digest": canonical_digest(body)}


def _healthy_dev(engine_digest: str) -> dict:
    return {
        "app_python_sha256": engine_digest,
        "measured": {"tp": 5, "fp": 0, "unsupported_confirmations": 0, "inference_attempts": 0},
    }


def _healthy_investigation() -> dict:
    return {
        "revision": "a" * 40,
        "hypotheses": [],
        "disprovals": [
            {"code": "ZERO_DIVISOR", "location": {"path": "x.py", "start": 5, "symbol": "ok"}, "assumption": "Guarded"}
        ],
        "coverage": {
            "verified_files": 4,
            "pending_files": 0,
            "omitted_hypotheses": 0,
            "omitted_candidates": 0,
            "inventory_complete": True,
        },
    }


def _healthy_settings():
    return SimpleNamespace(
        AI_EXECUTION_MODE="DETERMINISTIC",
        LOCAL_LLM_ENABLED=False,
        LOCAL_EMBEDDING_ENABLED=False,
        is_production=True,
    )


def test_readiness_grants_go_only_when_every_mandatory_gate_passes(monkeypatch):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: True)
    report = assess_production_readiness(
        investigations=[_healthy_investigation()],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        regression_receipt=_healthy_regression(digest),
        development_receipt=_healthy_dev(digest),
        settings=_healthy_settings(),
        require_production_enforcement=True,
        expected_engine_digest=digest,
    )
    assert report.decision == "GO"
    assert report.blockers == []
    assert all(report.gates.values())


@pytest.mark.parametrize("tamper_name,mutator", [
    ("missing_investigations", lambda kw, d: kw.update(investigations=None)),
    ("empty_investigations", lambda kw, d: kw.update(investigations=[])),
    ("zero_verified_files", lambda kw, d: kw["investigations"][0]["coverage"].update(verified_files=0)),
    ("unpinned_revision", lambda kw, d: kw["investigations"][0].update(revision="HEAD")),
    ("missing_graph_coverage", lambda kw, d: kw.update(graph_coverage=None)),
    ("incomplete_graph", lambda kw, d: kw["graph_coverage"].update(complete=False, unresolved_graph_relationships=1)),
    ("missing_historical_gate", lambda kw, d: kw.update(historical_gate=None)),
    ("missing_historical_engine_digest", lambda kw, d: kw["historical_gate"].pop("engine_digest")),
    ("stale_historical_engine_digest", lambda kw, d: kw["historical_gate"].update(engine_digest="0" * 64)),
    ("bool_spoofed_inference", lambda kw, d: kw["historical_gate"].update(inference_attempts=False)),
    ("missing_regression_receipt", lambda kw, d: kw.update(regression_receipt=None)),
    ("forged_regression_digest", lambda kw, d: kw["regression_receipt"].update(digest="f" * 64)),
    ("stale_regression_engine", lambda kw, d: kw["regression_receipt"]["execution"].update(engine="0" * 64)),
    ("missing_development_receipt", lambda kw, d: kw.update(development_receipt=None)),
    ("stale_development_receipt", lambda kw, d: kw["development_receipt"].update(app_python_sha256="0" * 64)),
    ("missing_runtime_settings", lambda kw, d: kw.update(settings=None)),
    ("non_deterministic_settings", lambda kw, d: kw.update(settings=SimpleNamespace(AI_EXECUTION_MODE="HYBRID", LOCAL_LLM_ENABLED=False, LOCAL_EMBEDDING_ENABLED=False))),
    ("mismatched_expected_engine_digest", lambda kw, d: kw.update(expected_engine_digest="1" * 64)),
    ("development_settings_cannot_pass_production_enforcement", lambda kw, d: kw.update(settings=SimpleNamespace(AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False, LOCAL_EMBEDDING_ENABLED=False, is_production=False))),
])
def test_adversarial_missing_forged_or_stale_evidence_always_forces_no_go(monkeypatch, tamper_name, mutator):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: True)
    kw = dict(
        investigations=[_healthy_investigation()],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        regression_receipt=_healthy_regression(digest),
        development_receipt=_healthy_dev(digest),
        settings=_healthy_settings(),
        require_production_enforcement=True,
        expected_engine_digest=digest,
    )
    mutator(kw, digest)
    report = assess_production_readiness(**kw)
    assert report.decision == "NO-GO", f"{tamper_name} bypassed readiness gate!"
    assert report.blockers, f"{tamper_name} produced NO-GO without explaining blockers"


def test_single_verified_critical_defect_forces_no_go(monkeypatch):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: True)
    inv = _healthy_investigation()
    inv["hypotheses"] = [{
        "code": "ZERO_DIVISOR",
        "state": "VERIFIED_STATIC_DEFECT",
        "function": "update",
        "location": {"path": "progress.py", "start": 288},
        "condition": "Elapsed time can equal zero.",
    }]
    report = assess_production_readiness(
        investigations=[inv],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        regression_receipt=_healthy_regression(digest),
        development_receipt=_healthy_dev(digest),
        settings=_healthy_settings(),
        require_production_enforcement=True,
        expected_engine_digest=digest,
    )
    assert report.decision == "NO-GO"
    assert report.summary_counts["confirmed_defects"] == 1
    assert any(b.code == "VERIFIED_CRITICAL_DEFECT" for b in report.blockers)
    assert report.top_improvements[0].code == "REMEDIATE_CONFIRMED_DEFECTS"


def test_production_enforcement_missing_forces_no_go(monkeypatch):
    digest = measure_engine()["engine"]
    monkeypatch.setattr("app.evaluation.readiness.acquisition_boundary_available", lambda _s: False)
    report = assess_production_readiness(
        investigations=[_healthy_investigation()],
        graph_coverage=_healthy_graph(),
        historical_gate=_healthy_historical(digest),
        regression_receipt=_healthy_regression(digest),
        development_receipt=_healthy_dev(digest),
        settings=_healthy_settings(),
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
