"""Tests for the LLM-independent multi-cycle autonomous rule discovery loop."""

from __future__ import annotations

from app.evaluation.improvement.autonomous_loop import run_autonomous_learning_cycles
from app.evaluation.improvement.digest import canonical_digest


def test_multi_cycle_autonomous_loop_promotes_sound_rules_and_rejects_poisoning():
    report = run_autonomous_learning_cycles()
    assert report["schema"] == "autonomous-rule-loop/1"
    assert report["cycles_executed"] == 4
    assert report["promoted_cycles"] == 3
    assert report["rejected_poisoned_candidates"] == 1
    assert report["unsound_false_disprovals_eliminated"] == 9
    assert report["grants_confirmation_authority"] is False
    assert report["grants_release_authority"] is False

    # Verify cryptographic digest integrity
    unsigned = {k: v for k, v in report.items() if k != "digest"}
    assert report["digest"] == canonical_digest(unsigned)

    # Verify Cycles 1-3 eliminated all false disprovals with zero prior-cycle regressions
    for outcome in report["outcomes"][:3]:
        assert outcome["promoted"] is True
        assert outcome["candidate_score"]["fp_unsound_disproval"] == 0
        assert outcome["candidate_score"]["fn"] == 0
        assert outcome["prior_cycle_regressions"] == 0

    # Verify Cycle 4 poisoned rule was strictly rejected
    poisoned = report["outcomes"][3]
    assert poisoned["promoted"] is False
    assert poisoned["rejection_reason"] == "UNSOUND_FALSE_DISPROVAL"
    assert poisoned["candidate_score"]["fp_unsound_disproval"] > 0
