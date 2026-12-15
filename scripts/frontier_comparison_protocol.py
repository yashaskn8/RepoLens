#!/usr/bin/env python3
"""Phase 9 Standardized Frontier Model Comparison Protocol Runner.

Runs RepoLens deterministically (zero LLM, zero paid external API calls) across the
frozen blind_holdout corpus under Track A (Blind Discovery), emits the standardized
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
    eval_res = run_evaluation(write_doc=False)
    bh = eval_res["splits"]["blind_holdout"]
    payload = {
        "protocol_version": "1.0.0",
        "comparative_superiority_status": "UNMEASURED",
        "disclosure": "No paid external frontier model APIs were called without authorization; frontier LLM columns are explicitly UNMEASURED.",
        "track_a_blind_holdout": {
            "RepoLens_Deterministic": {
                "llm_tokens_used": 0,
                "conditional_discovery_recall": bh["conditional_discovery_recall"],
                "exact_root_cause_accuracy": bh["exact_root_cause_accuracy"],
                "causal_chain_accuracy": bh["causal_chain_accuracy"],
                "appropriate_abstention_rate": bh["appropriate_abstention_rate"],
                "false_disprovals": bh["false_disprovals"],
                "unsupported_confirmations": bh["unsupported_confirmations"],
                "wall_clock_ms": bh["wall_clock_ms"],
                "peak_memory_kib": bh["peak_memory_kib"],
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
        table_lines = [
            head,
            "",
            marker,
            "",
            "| System | Track A Recall (Blind Holdout) | Exact Root-Cause Acc | Clean Control Abstention | Unsupported Confirmations | LLM Tokens | Wall-Clock (ms) | Status |",
            "|---|---:|---:|---:|---:|---:|---:|---|",
            (
                f"| **RepoLens (Deterministic)** | `{bh['conditional_discovery_recall']}` | `{bh['exact_root_cause_accuracy']}` | "
                f"`{bh['appropriate_abstention_rate']}` | `{bh['unsupported_confirmations']}` | `0` | `{bh['wall_clock_ms']}` | **MEASURED** |"
            ),
        ]
        for vendor, model in FRONTIER_COHORT:
            table_lines.append(
                f"| {vendor} `{model}` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |"
            )
        table_lines.extend([
            "",
            "> **Honest Disclosure**: Direct competitive superiority over frontier LLMs remains **`UNMEASURED`** until authorized equivalent-budget evaluations are executed on the frozen holdout corpus.",
            "",
        ])
        COMPARISON_DOC.write_text("\n".join(table_lines), encoding="utf-8")

    return payload


if __name__ == "__main__":
    out = run_protocol(update_doc=True)
    print(json.dumps(out, indent=2))
