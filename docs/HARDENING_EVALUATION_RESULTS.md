# RepoLens Controlled Synthetic Hardening Evaluation & Engine Ablation (v2.0.0)

> **Honest Classification Notice**: The splits below consist of **constructed synthetic multi-file programs** used for deterministic semantic regression, evidence-authority verification, and controlled engine ablation. They are **NOT** independently selected real-world open-source repositories and **NOT** an unseen blind holdout. Real-world open-source repository qualification results (WealthGenie pinned regression + 5 diverse unfamiliar open-source repositories via Playwright Chromium) are recorded separately in `docs/REAL_WORLD_QUALIFICATION_REPORT.md`.

- **Corpus Version**: `2.0.0`
- **LLM / Embedding Inference**: `false` (100% deterministic model-free execution)
- **WealthGenie Classification**: `REGRESSION_TARGET` (pinned `69a2470727f265d4303e4f8507eb0735a2a1ad90` — excluded from discovery metrics)
- **Discovery Input Leakage Check**: `PASSED` (zero expected answers, defect locations, or fix commits in separated inputs)

## Corrected Metrics with Real Denominators (Zero Inflated Precision / Zero Hardcoded Coverage)

| Metric | `dev` (6 pos / 3 neg, synthetic) | `validation` (10 pos / 6 neg, synthetic) | `synthetic_adversarial` (8 pos / 5 neg, synthetic) |
|---|---:|---:|---:|
| 1a. Confirmed Precision (TP / (TP+FP); UNDEFINED if 0 preds) | `1.0` | `1.0` | `1.0` |
| 1b. Confirmed Recall / Confirmation Coverage (confirmed_tp / pos) | `0.8333` | `0.6` | `0.75` |
| 1c. Confirmed Counts (TP / FP) | `5 / 0` | `6 / 0` | `6 / 0` |
| 2a. Conditional Precision (TP / (TP+FP), incl. extra FPs) | `1.0` | `1.0` | `1.0` |
| 2b. Conditional Discovery Recall (matched_tp / pos) | `1.0` | `1.0` | `1.0` |
| 2c. Extra False Positives on Defective Repos | `0` | `0` | `0` |
| 3a. Localization Accuracy (root path + symbol) | `1.0` | `1.0` | `1.0` |
| 3b. Exact Root-Cause Operation & Role Accuracy | `1.0` | `1.0` | `1.0` |
| 4. Structurally Validated Causal-Chain Accuracy | `1.0` | `1.0` | `1.0` |
| 5. Validated Competing-Hypothesis Elimination Rate | `1.0` | `1.0` | `1.0` |
| 6. False Disprovals | `0` | `0` | `0` |
| 7. Unsupported Confirmations | `0` | `0` | `0` |
| 8. Missed Critical Defects | `0` | `0` | `0` |
| 9. Appropriate Abstention Rate (Clean Controls) | `1.0` | `1.0` | `1.0` |
| 10a. Real Deep-Analysis File Coverage (analyzed / eligible) | `1.0 (9/9)` | `1.0 (21/21)` | `1.0 (15/15)` |
| 10b. Real Verified-Witness File Coverage (verified / eligible) | `0.5556 (5/9)` | `0.2857 (6/21)` | `0.4 (6/15)` |
| 11. Cross-Family Generalization | `6/6` | `10/10` | `8/8` |
| 12a. Wall-Clock Latency (ms) | `663.08` | `1001.02` | `758.42` |
| 12b. Peak Traced Memory (KiB) | `8863.4` | `2358.7` | `1826.4` |

## Controlled Per-Engine Enable/Disable Ablation (`validation` + `synthetic_adversarial`, 29 cases)

| Deterministic Engine | Full-Run Statuses | Solo Matched | Unique Lost When Disabled | Overlap | Proofs/Disprovals Delta | Solo FPs | Solo ms | Marginal Overhead ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `ATTESTED_CONTRACT_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 0 | 0 | 0 | 0p / 0d | 0 | 289.83 | 5.37 |
| `INVARIANT_DISCOVERY_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 0 | 0 | 0 | 0p / 0d | 0 | 214.98 | 9.25 |
| `COMPOSITIONAL_CAUSAL_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 15 | 15 | 0 | 0p / 0d | 0 | 340.47 | 169.8 |
| `JS_TS_COMPOSITIONAL_ENGINE` | `COMPLETED:3, NOT_APPLICABLE:26` | 1 | 1 | 0 | 0p / 0d | 0 | 202.36 | -33.01 |
| `CROSS_LANGUAGE_CONTRACT_ENGINE` | `COMPLETED:2, NOT_APPLICABLE:27` | 2 | 2 | 0 | 0p / 0d | 0 | 208.05 | -27.78 |
| `DOMAIN_CONTRACT_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 207.54 | -0.44 |
| `EXTERNAL_CONTRACT_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 192.03 | -8.92 |
| `SEMANTIC_SECURITY_FLOW_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 255.27 | 16.55 |

## Synthetic Adversarial Suite Per-Case Breakdown (Strict Mechanism & Source Matching)

| Case ID | Expected Defect | Expected Family | Matched Codes | Extra FP Codes | Engines |
|---|---|---|---|---|---|
| `bh_01_aviation_telemetry` | `True` | `UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR` | `UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_02_warehouse_robotics` | `True` | `MULTI_STEP_INVARIANT_VIOLATION` | `MULTI_STEP_INVARIANT_VIOLATION` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_03_hospital_triage` | `True` | `CROSS_INSTANCE_SHARED_STATE_CORRUPTION` | `CROSS_INSTANCE_SHARED_STATE_CORRUPTION` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_04_telecom_billing` | `True` | `ACCUMULATION_ROUNDING_DRIFT` | `ACCUMULATION_ROUNDING_DRIFT` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_05_solar_microgrid` | `True` | `ZERO_DIVISOR` | `ZERO_DIVISOR` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_06_cargo_customs` | `True` | `CROSS_LANGUAGE_CONTRACT_MISMATCH` | `CROSS_LANGUAGE_MISSING_REQUIRED_FIELD` | `NONE` | `CROSS_LANGUAGE_CONTRACT_ENGINE` |
| `bh_07_library_reservations` | `True` | `CACHE_INVALIDATION_ASYMMETRY` | `CACHE_INVALIDATION_ASYMMETRY` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_08_chemical_batching` | `True` | `STALE_RECOVERY_FLAG_IN_FINALLY` | `STALE_RECOVERY_FLAG_IN_FINALLY` | `NONE` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_09_clean_navigation` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` | `NONE` |
| `bh_10_clean_warehouse` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` | `NONE` |
| `bh_11_clean_microgrid` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` | `NONE` |
| `bh_12_clean_cache` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` | `NONE` |
| `bh_13_clean_reactor` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` | `NONE` |

> **Campaign 5 Verification Note**: Re-verified after tightening `_validate_competing_elimination` (source-line binding), separating `Q` vs `Z` UNSAT in `proof_checker.py`, enforcing `MISSING_SOURCE_BYTES_FOR_REPLAY_VERIFICATION`, removing `EXTERNAL_CONTRACT_ENGINE` replay self-certification, wiring POR into `explore_state_machine_violations`, and tightening `verify_minimal_correction` safe-input checks. Synthetic totals remain **`17/24` confirmed (`0` FPs, `1.0` confirmed precision)** and **`24/24` loc / exact-op / chain / competing-hypothesis elimination**. Real-world generalization is NOT inferred from these synthetic programs; see `docs/REAL_WORLD_QUALIFICATION_REPORT.md` Section 7 (`4/5` regression PRs discriminated in full pipeline, `0` causal FPs across 6 HEAD repos, **`0/4` untouched OOD historical PR recall**).
