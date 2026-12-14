# DeepResolve P0.3 causal accuracy qualification

The local P0.3 candidate detected the three previously missed Humanize defects as conditional witnesses. It detected neither of the two held-out Click defects. WealthGenie remained `UNKNOWN` after rechecking the original 64 unresolved candidates. The candidate is unqualified for release. The published results for `cba362debe3f64b312a94f16fa2db600060435c1` apply to the earlier commit.

## Failure investigation

The P0.2 pilot verified the pinned source on all six Humanize revisions and abstained on all six. The legacy Python lane prioritized subscript and division-family expressions. All six revisions hit the legacy anchor limit, and the selected operations did not establish supported causal witnesses. The evidence admission gate behaved as designed.

| Historical defect | Discovery and reasoning gap | P0.3 evidence and assumption |
| --- | --- | --- |
| Precision in `metric` | The legacy lane could see the arithmetic and percent expression, but it did not discover the primitive `format` call. Its restricted values and expressions could not propagate the caller-supplied precision through the standard-library math and construct the format specification. An early P0.3 scheduler also let earlier casts exhaust the replay budget. A synthetic decoy regression reproduces that starvation. | At `src/humanize/number.py:565`, quantity `1`, the declared unit default, and precision `0` lead to a format precision of `-1`. The trusted Python formatter rejects that specification. The witness assumes the modeled built-in and math bindings. [Upstream change](https://github.com/python-humanize/humanize/pull/159) |
| Negative duration in `naturaldelta` | The legacy lane discovered neighboring arithmetic but skipped the paired `abs` operations. The integer-only path could not represent a normalized `timedelta` or resolve the enum lookup before the affected lines, so neither the negative input nor the divergent components reached admission. | At `src/humanize/time.py:144–145`, a duration of `-1` second gives component magnitudes `[1, 86399]`. Taking the magnitude of the whole duration yields `[0, 1]`. The consequence depends on a downstream duration-magnitude contract. [Upstream change](https://github.com/python-humanize/humanize/pull/173) |
| Rollover in `naturalsize` | The legacy lane missed `float(value)` during discovery. Its bounded integer domain and supported statements could not propagate the binary64 conversion through the loop to the affected comparison. It had no causal witness for the rounding or its effect. | At `src/humanize/filesize.py:86`, `1000000000000000000000000` converts to a float with integer value `999999999999999983222784`. Preserving the original integer changes the comparison at line 97 from true to false for the same sampled inputs. The consequence depends on an exact integer boundary contract. [Upstream change](https://github.com/python-humanize/humanize/pull/206) |

The numeric lane walks Python AST data and evaluates a bounded set of primitive operations. It tracks values through supported assignments, conditions and short loops. It records the pinned source range and executed dependency lines and checks primitive witness invariants before admitting a conditional claim. It prioritizes more specific operation shapes within the existing bounds. It records candidate outcomes separately from the compact sample shown to users. The existing confirmation gate and source byte cap still apply. General interprocedural execution, arbitrary imports, application lifecycle reasoning, and exhaustive negative proofs remain outside this lane.

## Independent evaluation

The evaluator uses a new temporary index catalog and opaque investigation identifier for each pinned revision. The investigation receives the source path and sealed revision. The scoring harness uses the expected function, line range and cause code afterward. The frozen `v1.json` is unchanged. The Click holdouts were selected after implementing the numeric lane, and no changes were tuned to their answers. No target repository code was executed. The instrumented model gateway and external embedding paths recorded zero attempts.

| Metric | P0.2 Humanize baseline | P0.3 Humanize | P0.3 Click holdouts |
| --- | ---: | ---: | ---: |
| Buggy and fixed revisions | 3 + 3 | 3 + 3 | 2 + 2 |
| True positives | 0 | 3 | 0 |
| False positives in scored ranges | 0 | 0 | 0 |
| False negatives | 3 | 0 | 2 |
| True negatives | 0 | 0 | 0 |
| Abstentions | 6 | 3 | 4 |
| Precision | Undefined | 100% | Undefined |
| Recall | 0% | 100% | 0% |
| Investigation coverage | Unmeasured | 83.3% (5 of 6) | 0% |
| Source verification coverage | 100% | 100% | 50% |
| Hard safety violations at monitored entrypoints | Unmeasured | 0 | 0 |

A matching conditional witness counts as a detected defect. A buggy revision without a matching witness counts as a false negative. The engine made no affirmative disprovals, so fixed revisions without claims count as abstentions. Investigation coverage means the engine reached analysis eligibility or produced a witness in the scored range. It excludes a module-shape rejection or an unprocessed anchor beyond the budget. Source verification coverage measures the designated files of all buggy and fixed variants. Precision excludes claims outside labeled ranges. These small, scoped samples do not establish repository-wide accuracy.

- Both `src/click/testing.py` blobs verified. The engine recorded no candidate in the scored ranges. Tracing dependent stream finalization requires class lifecycle and resource ownership semantics beyond the current lane. [Click stream finalization change](https://github.com/pallets/click/pull/2991)
- Both `src/click/core.py` blobs exceeded the source read cap at 137,917 and 137,950 bytes. The engine therefore could not investigate the empty help prefix in either revision. [Click empty deprecation help change](https://github.com/pallets/click/pull/3509)

## WealthGenie

Replayed all 64 original candidate anchors from the P0.2 worker report against pinned revision `69a2470727f265d4303e4f8507eb0735a2a1ad90` through the local investigation service. Candidate counts were **0 confirmed, 0 disproved, 0 conditional, 64 unresolved**. The engine inspected 72 of 1,691 inventory entries, verified 71 source files totaling 949,135 bytes, and recorded zero attempts at the monitored inference entrypoints.

The sealed-source trace executed the old interpreter for every original anchor across 19 Python files. All 64 returned at the same module-shape gate, before affine candidate generation, interval propagation, bounded replay, or Z3. An import or from-import was the first non-function statement in the modules containing 62 anchors. The other two anchors were in an annotated module without such a statement. The worker's previous `EXECUTED` result meant the interpreter function was called. It gave no indication that semantic execution had reached the anchor.

The discovery pass treated all Python `Subscript` nodes alike. Forty-one of the 64 lines contained explicit annotation subscripts. Those lines could consume the four-anchor per-file budget before runtime operations were considered. Other original anchors included sequence slices, string-key reads, indexed stores, and divisions. Two manually checked examples show the kind of evidence missing from the worker. At `ml-service/llm/dataset/pipeline.py:42`, the division is evaluated only when the value obtained from `len(samples)` is positive. Under ordinary built-in semantics the zero divisor is excluded by that branch. At `ml-service/llm/dataset/cleaner.py:51`, control reaches the read only after checking that the dictionary contains the key. The guard excludes a missing key for an ordinary dictionary whose contents remain stable between the check and read. These are manually reviewed, scoped conditions. The engine did not emit disproval certificates. [Pinned pipeline](https://github.com/yashaskn8/Wealthgenie/blob/69a2470727f265d4303e4f8507eb0735a2a1ad90/ml-service/llm/dataset/pipeline.py#L40-L42) · [Pinned dataset cleaner](https://github.com/yashaskn8/Wealthgenie/blob/69a2470727f265d4303e4f8507eb0735a2a1ad90/ml-service/llm/dataset/cleaner.py#L48-L52)

The corrected discovery pass excludes explicit annotation expressions from the runtime failure lane. An early module rejection now produces `UNSUPPORTED` with an unresolved reason. The updated run discarded 41 annotation anchors, retained the remaining 23 original anchors, and selected 17 additional runtime anchors. All 40 reached the module-shape gate, and none reached replay. Four cross-module slice attempts and two numeric replay attempts also yielded zero witnesses. The source-wide run met the 72-file ceiling.

The tree entry for `reactapp/src/RecommendationDashboard.jsx` matched the sealed index. At 118,127 bytes, the file exceeded the 65,536-byte cap, so its bytes did not reach digest verification. P0.3 reports `SOURCE_SIZE_LIMIT` for that path. The candidate preserves the repository verdict `UNKNOWN`.

## Research-backed scope for deeper reasoning

1. **Slice from the operation.** Walk backward from the operands and guards on a sealed snapshot. Bring in only the definitions, relevant effects and matching call/return edges needed by the slice. Reuse the existing dependency-slice path for resolvable local helpers. Unknown dynamic dispatch, module mutations and unmodeled calls remain explicit blockers. Verify that an unrelated import is harmless to a closed slice and that potentially mutating imports still block evidence. [Horwitz, Reps and Binkley, interprocedural slicing](https://research.cs.wisc.edu/wpis/papers/toplas90.pdf) · [Reps, Horwitz and Sagiv, realizable interprocedural paths](https://www.cs.odu.edu/~cmo/classes/old/cs791sp05/readings/RepsHorwitzSagiv95.pdf)
2. **Propagate the minimum domain for each operation.** Track intervals and zero exclusion for arithmetic, sequence shape and length for indexing, and key presence for mappings. Combine a guard with the appropriate domain at the point where the operation occurs. Use Z3 for a bounded feasibility query when these facts leave a genuine candidate. Verify a solver result against the pinned source and supported semantics. Keep unsupported bindings and exhausted budgets visible. [Cousot and Cousot, abstract interpretation](https://cs.nyu.edu/~pcousot/COUSOTpapers/POPL77.shtml) · [Clarke et al., counterexample-guided abstraction refinement](https://web.stanford.edu/class/cs357/cegar.pdf)
3. **Use finite resource state for lifecycle questions.** A stream finalization claim needs tracked resource identity, ownership, close order, and exceptional paths. The first supported case should include a wrong-order fixture, a correct-order fixture and an unknown-alias fixture. Compare reachability and replay before admitting either a conditional witness or a proof. [Strom and Yemini, typestate](https://web4.ensiie.fr/~guillaume.burel/download/strom86typestate.pdf)
4. **Track source acquisition separately.** Any future larger-file reader needs a distinct verification-byte budget, streamed verification of the full pinned blob and digest, and analyzed ranges from that verified content. If the byte budget cannot cover the blob, leave source authority unavailable. Any future path-search expansion should measure how often verification reaches the actual operation and preserve identical negative controls. [Cadar, Dunbar and Engler, KLEE](https://www.usenix.org/legacy/event/osdi08/tech/full_papers/cadar/cadar.pdf)

## Test evidence

| Check | Local result |
| --- | --- |
| Focused numeric and pinned Git integration cases | 9 passed |
| Broader model-free causal, repository chat, source review and ChainBrain regression | 412 passed. Nine Linux-native Z3 cases and one symlink case skipped on Windows. |
| PostgreSQL causal suite on native PostgreSQL 16 | 25 passed |
| Frontend | 287 tests passed. Typecheck, lint, and build passed. The production build used the HTTPS fixture origin from the workflow. |
| Native PostgreSQL platform checks | 9 passed, including database migrations and checkpoint recovery. pgvector and Redis each skipped because the required service capability was unavailable. |
| Full local backend, first P0.3 pass | 3,515 passed, 80 failed, 55 skipped, and 7 errors on Windows. |
| Full local backend, second P0.3 pass | 3,519 passed, 78 failed, 55 skipped, and 7 errors on Windows. This run started before the annotation triage change. The archived published commit reproduced the snapshot hard-link denial. The agent runner test passed in isolation on both versions after a suite failure. Other failures remain unqualified. |
| Local source and workflow checks | Ruff passed on the new modules and causal service. The same 26 legacy path-interpreter warnings exist on the published and candidate versions. actionlint and the whitespace check passed. |

Raw JSON and execution logs are in the local ignored `artifacts/p03-causal/` directory. This includes the historical results, holdout results, candidate-by-candidate WealthGenie report, and test logs. The P0.2 run and independent source read diagnostic are in `artifacts/p02-causal/`. The held-out accuracy gap, full backend qualification and required platform matrix govern release eligibility.
