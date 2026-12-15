# RepoLens Independent Hardening Evaluation Results (12-Metric Scorecard)

- **Corpus Version**: `1.0.0`
- **LLM / Embedding Inference**: `false` (100% deterministic model-free execution)
- **WealthGenie Classification**: `REGRESSION_TARGET` (pinned `69a2470727f265d4303e4f8507eb0735a2a1ad90` — **excluded** from blind discovery metrics)
- **Blind Holdout Leakage Check**: `PASSED` (zero expected answers, defect locations, or fix commits in `blind_holdout/inputs.json`)

## 12-Metric Qualification Summary by Split

| Metric | `dev` (6 pos / 3 neg) | `validation` (10 pos / 6 neg) | `blind_holdout` (8 pos / 5 neg, FROZEN) |
|---|---:|---:|---:|
| 1. Confirmed Precision | `1.0` | `1.0` | `1.0` |
| 2. Conditional Discovery Recall | `1.0` | `1.0` | `1.0` |
| 3. Exact Root-Cause Operation Accuracy | `1.0` | `0.9` | `0.875` |
| 4. Causal-Chain Accuracy | `1.0` | `1.0` | `1.0` |
| 5. Competing-Hypothesis Elimination Rate | `0.5` | `1.0` | `1.0` |
| 6. False Disprovals | `0` | `0` | `0` |
| 7. Unsupported Confirmations | `0` | `0` | `0` |
| 8. Missed Critical Defects | `0` | `0` | `0` |
| 9. Appropriate Abstention Rate (Clean Controls) | `1.0` | `1.0` | `1.0` |
| 10. Verified Semantic Coverage | `1.0` | `1.0` | `1.0` |
| 11. Cross-Family Generalization | `6/6` | `10/10` | `8/8` |
| 12a. Wall-Clock Latency (ms) | `627.81` | `939.83` | `713.97` |
| 12b. Peak Traced Memory (KiB) | `8308.5` | `1857.2` | `1608.7` |

## Per-Engine Measured Contribution (`validation` + `blind_holdout`)

| Deterministic Engine | Validation Hits | Blind Holdout Hits | Combined Latency (ms) |
|---|---:|---:|---:|
| `ATTESTED_CONTRACT_ENGINE` | 0 | 0 | 43.6 |
| `COMPOSITIONAL_CAUSAL_ENGINE` | 8 | 7 | 617.92 |
| `CROSS_LANGUAGE_CONTRACT_ENGINE` | 1 | 1 | 5.29 |
| `DOMAIN_CONTRACT_ENGINE` | 0 | 0 | 23.22 |
| `ECMASCRIPT_SEMANTIC_FLOW` | 1 | 0 | 0.0 |
| `INVARIANT_DISCOVERY_ENGINE` | 0 | 0 | 46.67 |
| `REPOLENS_CORE_SEMANTIC` | 2 | 1 | 0.0 |
| `SEMANTIC_SECURITY_FLOW_ENGINE` | 0 | 0 | 1.47 |

## Blind Holdout Per-Case Breakdown (Evaluated Frozen Without Tuning)

| Case ID | Expected Defect | Expected Family | Detected Codes | Engines |
|---|---|---|---|---|
| `bh_01_aviation_telemetry` | `True` | `UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR` | `UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_02_warehouse_robotics` | `True` | `MULTI_STEP_INVARIANT_VIOLATION` | `MULTI_STEP_INVARIANT_VIOLATION` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_03_hospital_triage` | `True` | `CROSS_INSTANCE_SHARED_STATE_CORRUPTION` | `CROSS_INSTANCE_SHARED_STATE_CORRUPTION` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_04_telecom_billing` | `True` | `ACCUMULATION_ROUNDING_DRIFT` | `ACCUMULATION_ROUNDING_DRIFT` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_05_solar_microgrid` | `True` | `ZERO_DIVISOR` | `ZERO_DIVISOR` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_06_cargo_customs` | `True` | `CROSS_LANGUAGE_CONTRACT_MISMATCH` | `CROSS_LANGUAGE_MISSING_REQUIRED_FIELD` | `CROSS_LANGUAGE_CONTRACT_ENGINE` |
| `bh_07_library_reservations` | `True` | `CACHE_INVALIDATION_ASYMMETRY` | `CACHE_INVALIDATION_ASYMMETRY` | `COMPOSITIONAL_CAUSAL_ENGINE` |
| `bh_08_chemical_batching` | `True` | `STALE_RECOVERY_FLAG_IN_FINALLY` | `STALE_RECOVERY_FLAG_IN_FINALLY` | `COMPOSITIONAL_CAUSAL_ENGINE, REPOLENS_CORE_SEMANTIC` |
| `bh_09_clean_navigation` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` |
| `bh_10_clean_warehouse` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` |
| `bh_11_clean_microgrid` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` |
| `bh_12_clean_cache` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` |
| `bh_13_clean_reactor` | `False` | `CLEAN_CONTROL` | `NONE` | `NONE` |
