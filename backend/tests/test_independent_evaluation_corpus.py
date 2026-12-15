"""Evaluation Corpus Honesty, Leakage Protection, Strict Matching & Controlled Ablation Tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate_hardening_corpus import (  # type: ignore[import-not-found]
    CORPUS_DIR,
    assert_zero_blind_holdout_leakage,
    run_evaluation,
)


def test_wealthgenie_explicitly_labeled_regression_target_never_blind():
    reg = json.loads((CORPUS_DIR / "regression" / "wealthgenie_manifest.json").read_text(encoding="utf-8"))
    assert reg["split_role"] == "REGRESSION_TARGET"
    assert reg["blind_discovery_eligible"] is False
    assert reg["pinned_revision"] == "69a2470727f265d4303e4f8507eb0735a2a1ad90"


def test_synthetic_adversarial_suite_honestly_classified_and_leakage_free():
    manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
    adv_meta = manifest["splits"]["synthetic_adversarial"]
    assert adv_meta["role"] == "SYNTHETIC_ADVERSARIAL_SUITE"
    assert adv_meta["is_real_world_blind_holdout"] is False

    adv_inputs = json.loads((CORPUS_DIR / "blind_holdout" / "inputs.json").read_text(encoding="utf-8"))
    assert adv_inputs["frozen"] is True
    assert_zero_blind_holdout_leakage(adv_inputs)
    assert len(adv_inputs["repositories"]) == 13


def test_honest_evaluation_harness_no_fake_precision_no_hardcoded_coverage_and_real_ablation():
    res = run_evaluation(write_doc=False, run_ablation=True)
    assert res["llm_used"] is False
    assert res["is_real_world_blind_holdout"] is False

    for split_name in ("dev", "validation", "synthetic_adversarial"):
        s = res["splits"][split_name]
        # Zero confirmed predictions MUST yield None (UNDEFINED), NEVER 1.0!
        if s["confirmed_tp"] + s["confirmed_fp"] == 0:
            assert s["confirmed_precision"] is None
        else:
            assert 0.0 <= s["confirmed_precision"] <= 1.0
        # Real semantic coverage denominators must be present and derived from actual files
        sc = s["semantic_coverage"]
        assert sc["eligible_source_files"] > 0
        assert sc["deeply_analyzed_files"] <= sc["eligible_source_files"]
        assert sc["verified_files"] <= sc["eligible_source_files"]
        assert s["false_disprovals"] == 0, f"False disprovals in {split_name}: {s}"
        assert s["unsupported_confirmations"] == 0, f"Unsupported confirmations in {split_name}: {s}"
        assert s["appropriate_abstention_rate"] == 1.0, f"False positives on clean controls in {split_name}: {s}"
        assert s["conditional_discovery_recall"] >= 0.85, f"Low recall in {split_name}: {s}"

    ablation = res["controlled_ablation"]
    assert "COMPOSITIONAL_CAUSAL_ENGINE" in ablation
    assert "CROSS_LANGUAGE_CONTRACT_ENGINE" in ablation
    assert ablation["COMPOSITIONAL_CAUSAL_ENGINE"]["unique_discoveries_lost_when_disabled"] >= 1
    assert ablation["CROSS_LANGUAGE_CONTRACT_ENGINE"]["unique_discoveries_lost_when_disabled"] >= 1
