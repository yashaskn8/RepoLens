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
| 1b. Confirmed Recall / Confirmation Coverage (confirmed_tp / pos) | `0.5` | `0.6` | `0.75` |
| 1c. Confirmed Counts (TP / FP) | `3 / 0` | `6 / 0` | `6 / 0` |
| 2a. Conditional Precision (TP / (TP+FP), incl. extra FPs) | `1.0` | `1.0` | `1.0` |
| 2b. Conditional Discovery Recall (matched_tp / pos) | `1.0` | `1.0` | `1.0` |
| 2c. Extra False Positives on Defective Repos | `0` | `0` | `0` |
| 3a. Localization Accuracy (root path + symbol) | `1.0` | `0.9` | `0.875` |
| 3b. Exact Root-Cause Operation & Role Accuracy | `0.3333` | `0.7` | `0.75` |
| 4. Structurally Validated Causal-Chain Accuracy | `0.5` | `0.8` | `0.75` |
| 5. Validated Competing-Hypothesis Elimination Rate | `0.5` | `0.9` | `1.0` |
| 6. False Disprovals | `0` | `0` | `0` |
| 7. Unsupported Confirmations | `0` | `0` | `0` |
| 8. Missed Critical Defects | `0` | `0` | `0` |
| 9. Appropriate Abstention Rate (Clean Controls) | `1.0` | `1.0` | `1.0` |
| 10a. Real Deep-Analysis File Coverage (analyzed / eligible) | `1.0 (9/9)` | `1.0 (21/21)` | `1.0 (15/15)` |
| 10b. Real Verified-Witness File Coverage (verified / eligible) | `0.3333 (3/9)` | `0.2857 (6/21)` | `0.4 (6/15)` |
| 11. Cross-Family Generalization | `6/6` | `10/10` | `8/8` |
| 12a. Wall-Clock Latency (ms) | `576.1` | `874.75` | `638.47` |
| 12b. Peak Traced Memory (KiB) | `8738.1` | `2234.8` | `1746.0` |

## Controlled Per-Engine Enable/Disable Ablation (`validation` + `synthetic_adversarial`, 29 cases)

| Deterministic Engine | Full-Run Statuses | Solo Matched | Unique Lost When Disabled | Overlap | Proofs/Disprovals Delta | Solo FPs | Solo ms | Marginal Overhead ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `ATTESTED_CONTRACT_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 0 | 0 | 0 | 0p / 0d | 0 | 174.93 | 4.97 |
| `INVARIANT_DISCOVERY_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 0 | 0 | 0 | 0p / 0d | 0 | 183.07 | -63.2 |
| `COMPOSITIONAL_CAUSAL_ENGINE` | `COMPLETED:28, NOT_APPLICABLE:1` | 15 | 15 | 0 | 0p / 0d | 0 | 338.91 | 158.38 |
| `JS_TS_COMPOSITIONAL_ENGINE` | `COMPLETED:3, NOT_APPLICABLE:26` | 0 | 0 | 0 | 0p / 0d | 0 | 172.04 | -32.47 |
| `CROSS_LANGUAGE_CONTRACT_ENGINE` | `COMPLETED:2, NOT_APPLICABLE:27` | 2 | 2 | 0 | 0p / 0d | 0 | 172.3 | 0.34 |
| `DOMAIN_CONTRACT_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 177.52 | -2.62 |
| `EXTERNAL_CONTRACT_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 182.03 | 5.68 |
| `SEMANTIC_SECURITY_FLOW_ENGINE` | `COMPLETED:29` | 0 | 0 | 0 | 0p / 0d | 0 | 189.82 | 17.23 |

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
