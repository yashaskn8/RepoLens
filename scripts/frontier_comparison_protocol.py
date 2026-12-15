#!/usr/bin/env python3
"""Phase 9 / Campaign 2 Standardized Frontier Model Comparison Protocol Runner.

Runs RepoLens deterministically (zero LLM, zero paid external API calls) across the
controlled `synthetic_adversarial` suite (explicitly disclosed as constructed synthetic
programs, NOT real-world open-source repositories) under Track A, emits the standardized
comparison manifest with late-2026 frontier baselines explicitly marked `UNMEASURED`,
and updates Section 4 of `docs/FRONTIER_MODEL_COMPARISON.md`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate_hardening_corpus import run_evaluation  # type: ignore[import-not-found]

COMPARISON_DOC = REPO_ROOT / "docs" / "FRONTIER_MODEL_COMPARISON.md"

FRONTIER_COHORT = [
    ("OpenAI", "GPT-6.3 Astra"),
    ("OpenAI", "GPT-6.1 Sol"),
    ("Google DeepMind", "Gemini 4 Neon"),
    ("Google DeepMind", "Gemini 4 Carbon"),
    ("Anthropic", "Claude Opus 5.5"),
    ("Anthropic", "Claude Sonnet 5.5"),
    ("Alibaba Qwen", "Qwen 3.8"),
    ("Alibaba Qwen", "Qwen Max"),
]


def run_protocol(*, update_doc: bool = True) -> dict:
    eval_res = run_evaluation(write_doc=False, run_ablation=False)
    adv = eval_res["splits"]["synthetic_adversarial"]
    payload = {
        "protocol_version": "2.0.0",
        "comparative_superiority_status": "UNMEASURED",
        "suite_classification": "SYNTHETIC_ADVERSARIAL_CONTROLLED (NOT real-world blind holdout)",
        "disclosure": "No paid external frontier model APIs were called without authorization; frontier LLM columns are explicitly UNMEASURED.",
        "track_a_synthetic_adversarial": {
            "RepoLens_Deterministic": {
                "llm_tokens_used": 0,
                "confirmed_precision": adv["confirmed_precision"],
                "confirmed_recall": adv["confirmed_recall"],
                "conditional_precision": adv["conditional_precision"],
                "conditional_discovery_recall": adv["conditional_discovery_recall"],
                "localization_accuracy": adv["localization_accuracy"],
                "exact_root_cause_operation_accuracy": adv["exact_root_cause_operation_accuracy"],
                "causal_chain_accuracy": adv["causal_chain_accuracy"],
                "competing_hypothesis_elimination_rate": adv["competing_hypothesis_elimination_rate"],
                "appropriate_abstention_rate": adv["appropriate_abstention_rate"],
                "false_disprovals": adv["false_disprovals"],
                "unsupported_confirmations": adv["unsupported_confirmations"],
                "wall_clock_ms": adv["wall_clock_ms"],
                "peak_memory_kib": adv["peak_memory_kib"],
            },
            **{
                model: {
                    "vendor": vendor,
                    "status": "UNMEASURED",
                    "reason": "External paid API not invoked (authorization required).",
                }
                for vendor, model in FRONTIER_COHORT
            },
        },
    }

    if update_doc and COMPARISON_DOC.exists():
        text = COMPARISON_DOC.read_text(encoding="utf-8")
        marker = "## 4. Measured RepoLens Baseline vs. Unmeasured Frontier Models"
        head = text.split(marker, 1)[0].rstrip()
        conf_p = adv["confirmed_precision"] if adv["confirmed_precision"] is not None else "UNDEFINED (0 preds)"
        table_lines = [
            head,
            "",
            marker,
            "",
            "> **Suite Classification**: Numbers below are measured on the controlled `synthetic_adversarial` suite (8 constructed defect cases + 5 clean controls, NOT real-world repositories and NOT an unseen blind holdout). Real-world open-source repository findings are reported separately in `docs/REAL_WORLD_QUALIFICATION_REPORT.md`.",
            "",
            "| System | Confirmed Prec / Recall | Conditional Prec / Recall | Exact Root-Cause Op Acc | Causal-Chain Acc | Clean Control Abstention | LLM Tokens | Wall-Clock (ms) | Status |",
            "|---|---|---|---|---|---|---|---|---|",
            (
                f"| **RepoLens (Deterministic)** | `{conf_p}` / `{adv['confirmed_recall']}` | "
                f"`{adv['conditional_precision']}` / `{adv['conditional_discovery_recall']}` | "
                f"`{adv['exact_root_cause_operation_accuracy']}` | `{adv['causal_chain_accuracy']}` | "
                f"`{adv['appropriate_abstention_rate']}` | `0` | `{adv['wall_clock_ms']}` | **MEASURED (Synthetic)** |"
            ),
        ]
        for vendor, model in FRONTIER_COHORT:
            table_lines.append(
                f"| {vendor} `{model}` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |"
            )
        table_lines.extend([
            "",
            "> **Honest Disclosure**: Direct competitive superiority over frontier LLMs remains **`UNMEASURED`** until authorized equivalent-budget evaluations are executed on independently adjudicated real-world repository revisions.",
            "",
        ])
        COMPARISON_DOC.write_text("\n".join(table_lines), encoding="utf-8")

    return payload


if __name__ == "__main__":
    out = run_protocol(update_doc=True)
    print(json.dumps(out, indent=2))
