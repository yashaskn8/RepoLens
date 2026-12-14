# DeepResolve source slicing and guard qualification

P0.4 adds operation-level guard proofs, a finite model for explicit buffered-stream finalization, and a larger verified source window for causal investigations. The existing positive-evidence admission path still controls the repository verdict. The candidate remains local.

## Reasoning and evidence

- A Python guard proof works backward from a specific operator. It follows a reaching assignment and the applicable guard through a branch or an early exit. The supported checks exclude a zero divisor under ordinary integer semantics, a missing plain string key in a stable built-in dictionary, or a nonnegative index outside the proved length of a stable built-in sequence.
- A narrow cross-module value summary handles unambiguous direct imports of simple integer-returning helpers. It uses the same repository module resolver as dependency navigation and obtains support through the sealed-revision reader. The saved proof cites the import, call, returned expression, guard, and target operation where applicable.
- A proven precondition is shown as a scoped disproval with its assumptions, source locations, and blob identities. It does not resolve other operations on the same line. Ambiguous bindings, unsupported effects, stale authority, and exhausted budgets do not produce proofs.
- The resource lane can track a buffered writer and the identity of its backing byte stream through local aliases. It can replay an explicit flush reached after closure in supported straight-line and `try/finally` paths. Implicit destruction, class dispatch, and unknown ownership remain outside that lane.
- Causal acquisition can stream-verify larger blobs up to 192 KiB, with a separate 512 KiB cumulative budget inside the investigation budget. It verifies exact indexed length, Git object identity, and the sealed content digest before exposing source bytes to an analyzer. Ordinary source review keeps its existing limit.
- The proof lane uses finite, deterministic guard rules. The existing native Z3 lane remains a candidate generator for eligible integer paths and still requires replay. It was unavailable on the Windows host. The benchmark sentinels observed zero model or external embedding attempts, and the engine executed no evaluated repository code.

## Pinned WealthGenie replay

The investigation ran on `69a2470727f265d4303e4f8507eb0735a2a1ad90`. It verified **72 of 72 examined files**, totaling **1,067,262 bytes**. Attestation now covers `reactapp/src/RecommendationDashboard.jsx`, the 118,127-byte blob omitted by the prior limit. The ECMAScript lane abstained after Tree-sitter reported an error at line 1353 of the verified blob. The repository verdict remains **UNKNOWN**.

Of the original 64 anchors, 41 were annotation-only, four gained a scoped guard proof, and 19 remained unresolved. The same bounded run found one further guard proof outside the original anchors.

| Pinned source | Failure excluded under the recorded assumptions |
| --- | --- |
| `ml-service/llm/dataset/cleaner.py:51` | Missing dictionary key |
| `ml-service/llm/dataset/formatter.py:37` | Missing dictionary key |
| `ml-service/llm/dataset/loader.py:38` | Missing dictionary key |
| `ml-service/llm/dataset/pipeline.py:42` | Zero divisor |
| `ml-service/llm/evaluation/metrics.py:53` | Zero divisor |

## Accuracy

| Metric | Humanize historical | Click holdouts |
| --- | ---: | ---: |
| True positives | 3 | 0 |
| False positives within scored ranges | 0 | 0 |
| False negatives | 0 | 2 |
| True negatives | 0 | 0 |
| Abstentions | 3 | 4 |
| Precision | 100% | Undefined |
| Recall | 100% | 0% |
| Investigation coverage | 5 of 6 | 0 of 4 |
| Source verification coverage | 6 of 6 | 4 of 4 |
| Hard violations at monitored inference entrypoints | 0 | 0 |

The frozen manifests were unchanged. The three Humanize detections were conditional witnesses for precision, duration, and rollover. Neither Click defect was detected. Stream finalization in that holdout still requires interprocedural class and resource lifetime semantics. The empty help-prefix issue still requires a string-output contract and class-method semantics. Both Click source pairs now verify, so acquisition no longer explains the remaining misses.

## Execution evidence

| Check | Result |
| --- | --- |
| Deterministic causal, source, repository-chat, and ChainBrain suite | 427 passed, 10 skipped. The separate pinned helper test passed after it was added. |
| Guard and streamed-attestation checks | 15 passed, including a standard-library oracle and a rejected digest mismatch. |
| Native PostgreSQL causal, source, and guard suite | 35 passed. The separate pinned helper test also passed on PostgreSQL. |
| Native platform suite | 9 passed, 2 skipped. The host did not have pgvector or Redis available. |
| Frontend | 287 tests passed, plus type checking, lint, and production build with the CI fixture origin. |
| Full Windows backend suite | 3,534 passed, 79 failed, 55 skipped, and 7 errors. The failure list matched the P0.3 Windows run except for one new Git fixture that inherited incomplete environment configuration. The affected fixtures now use the shared clean Git environment. |
| Final focused rerun with malformed ambient Git configuration | 48 passed, including the fixture that failed during the full run. |

The local ignored `artifacts/p04-causal/` directory contains the benchmark and WealthGenie JSON, the test logs, and the backend JUnit report. P0.3 provides the before measurements and the archived baseline comparison in the [previous qualification report](P03_CAUSAL_QUALIFICATION.md).
