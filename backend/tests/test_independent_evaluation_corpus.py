"""Phase 8 Independent Evaluation Corpus Leakage, Separation & Determinism Tests."""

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


def test_blind_holdout_inputs_have_zero_metadata_leakage():
    bh_inputs = json.loads((CORPUS_DIR / "blind_holdout" / "inputs.json").read_text(encoding="utf-8"))
    assert bh_inputs["frozen"] is True
    assert_zero_blind_holdout_leakage(bh_inputs)
    assert len(bh_inputs["repositories"]) == 13  # 8 unfamiliar defect repos + 5 clean controls


def test_12_metric_evaluation_harness_achieves_zero_false_positives_and_high_generalization():
    res = run_evaluation(write_doc=False)
    assert res["llm_used"] is False
    for split_name in ("dev", "validation", "blind_holdout"):
        s = res["splits"][split_name]
        assert s["false_disprovals"] == 0, f"False disprovals in {split_name}: {s}"
        assert s["unsupported_confirmations"] == 0, f"Unsupported confirmations in {split_name}: {s}"
        assert s["appropriate_abstention_rate"] == 1.0, f"False positives on clean controls in {split_name}: {s}"
        assert s["conditional_discovery_recall"] >= 0.85, f"Low recall in {split_name}: {s}"
        assert s["exact_root_cause_accuracy"] >= 0.85, f"Low root-cause accuracy in {split_name}: {s}"
