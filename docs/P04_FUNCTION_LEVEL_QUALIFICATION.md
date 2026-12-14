# RepoLens P0.4 function-level qualification

Local main is based on `cba362debe3f64b312a94f16fa2db600060435c1`. This candidate extends model-free replay of specific Python behaviors. Independent accuracy and native Z3 qualification remain open. The candidate is local and unpromoted.

The [focused recovery report](P04_FOCUSED_RECOVERY.md) records the subsequent Streamlink discovery, WealthGenie routing traces, and regression fixture corrections.

## Implementation

- The primitive interpreter selects the top-level function at a source anchor, preserves its whole-function lexical bindings, and gives the existing affine, interval, and bounded replay engines the relevant statement prefix. Unknown bindings, dynamic defaults, decorators, nested scopes, and unsupported module effects produce explicit abstention reasons.
- The existing resource interpreter models explicit plain-class construction, receiver identity, attribute writes, bound methods, return values, aliases, standard stream ownership, context exit, and bounded `try/finally`. It cites both the operation and relevant object method lines. It resolves a named callee before evaluating resource operations in its arguments. This preserves Python's evaluation order and prevents a false conditional when a callable is unresolved. Inheritance, reflection, external dispatch, and implicit garbage-collection order remain outside the model.
- Scoped string replay propagates bounded concatenation, plain f-strings, and primitive trimming. Candidate discovery recognizes explicit assertions with supported string transformations. Replay requires a failing assertion and records the assumption that assertions are enabled. Standard-library stream calls cover a bounded set of write, read, flush, and cleanup behavior. The new tests cover both failing and corrected cases, aliased state, attribute reassignment, and unsupported inheritance.
- The Git inventory reads tree metadata through the raw metadata entry point and verifies its object identity. This restores warm-cache reuse and excluded-source backpressure. A corruption regression test checks that tree identity verification still fails closed.

## Matched full backend comparison

The published baseline and the clean full-run candidate snapshots used the same Python 3.14.10 interpreter, dependencies, test profile, and default test database settings. Developer dotenv files were excluded. Test identities and observed causes were matched from JUnit and captured logs.

| Snapshot | Passed | Failed | Skipped | Errors |
| --- | ---: | ---: | ---: | ---: |
| Published baseline | 3,527 | 39 | 55 | 7 |
| Clean candidate through function scoping | 3,592 | 38 | 55 | 7 |
| Clean candidate through object and output reasoning | 3,596 | 38 | 55 | 7 |

All 45 failures and errors on the latest full-run candidate matched the baseline by test identity and observed cause. Eight were Windows filesystem hard-link denials and 18 were missing `findings` schema errors in legacy SQLite test sessions. Seven staging-worker failures shared an unsuccessful worker result, with six missing result files and one completed fixture returning a failure exit code. Four branch-resolution tests received no ref in the full run. All five isolated branch probes passed on each snapshot, leaving the full-run trigger unresolved. A disposable Git fetch returned exit 128, and a standalone reproduction reached a Git for Windows MSYS permission denial in both the system temporary directory and the workspace. Seven further pre-existing failures have incomplete cause attribution, including the offline model-route, remediation response, and scan acceptance checks. The baseline-only source review failure showed malformed ambient Git configuration.

Two earlier candidate regressions were verified separately before the metadata correction. Warm projection reuse and storage backpressure both detected unwanted reads because Git trees went through the blob-payload entry point. The same 12 checkpoint and index probes passed on both baseline and corrected candidate. The earlier working-checkout run inherited developer dotenv settings and was excluded from the matched comparison. The developer settings file was preserved.

The completed comparison is in `artifacts/p04-function/baseline.log`, `candidate-object-final-retry.log`, their JUnit files, and `candidate-object-final-retry-regression-classifications.json`. The last full run froze before two final corrections. Those corrections concern the resource callee evaluation order and the Windows PostgreSQL test fixture's nested loop. The affected backend suite, PostgreSQL platform and causal tests, four benchmark groups, and pinned WealthGenie run were repeated with the final corrections. `candidate-snapshot-differences.json` records the difference between the full-run and final targeted snapshots.

## Four development defects

All eight pinned buggy and fixed source ranges verified. The traces preserve source attestation, discovered candidates, scope probes, dependencies, modeling, path exploration, witness generation, replay, and admission as distinct stages. Each case stopped before a scoped witness or evidence admission.

| Case | First stop and source-backed cause |
| --- | --- |
| Click stream finalization | **Discovery.** In `src/click/testing.py` lines 98–100 construct a shared output and two dependent buffers. The failing forwarded flush is at line 82. A dependent stream can flush during teardown after its output closes. The fixed destructor closes both dependents first at lines 110–112. The scored constructor range generated no candidate. Following the failure further would require inherited `BytesIO` method dispatch and a justified implicit finalization order. [Upstream fix](https://github.com/pallets/click/pull/2991) |
| Click empty deprecation help | **Discovery.** In `src/click/core.py` lines 1185–1192, empty help text reaches a formatted string that prepends a literal separator to the deprecation label. The value reaches the formatter at line 1198. The range has no modeled output contract. The remaining path involves method state, the translation binding, label formatting, and the output call. [Upstream fix](https://github.com/pallets/click/pull/3509) |
| Streamlink zero elapsed time | **Anchor budget.** In `src/streamlink_cli/utils/progress.py` line 288 divides by the elapsed time since the earliest recorded timestamp. The denominator is zero when that timestamp equals the current reading and history meets the threshold. Discovery retained the operation as budget-exhausted. An isolated probe reached `Progress.update` and explicitly rejected the method scope before dependency or path analysis. The missing semantics are mutable history, clock values, and the lock-protected receiver state. [Upstream fix](https://github.com/streamlink/streamlink/pull/6498) |
| Streamlink close before open | **Discovery.** In `src/streamlink/stream/segmented/segmented.py` lines 325–337 construct a buffer, writer and worker, then propagate close without checking whether those workers started. The fixed revision records the open state at lines 330–338 and guards close at 341–342. The user-visible consequence described upstream is unexpected shutdown logging, including from inherited IOBase finalization. Establishing it requires the reader and worker lifecycle and a supported observable effect. A generic `close()` call alone supplies insufficient evidence. [Upstream fix](https://github.com/streamlink/streamlink/pull/7146) |

The machine-readable records are `click-traces.json` and `streamlink-traces.json` under the P0.4 artifact directory.

## Independent accuracy

The evaluator passed only repository identity, pinned revision, and source path to the investigation. Expected behavior, line ranges, and cause codes stayed in the scorer. After implementing the new semantics, I selected two published Rich output fixes. They cover [custom terminators with no print objects](https://github.com/Textualize/rich/pull/4075) and [trailing newline preservation in ANSI decode](https://github.com/Textualize/rich/pull/4076). The repositories were read passively.

| Metric | Humanize historical | Click development | Streamlink development | Rich fresh holdouts |
| --- | ---: | ---: | ---: | ---: |
| Buggy and fixed inputs | 3 + 3 | 2 + 2 | 2 + 2 | 2 + 2 |
| Confirmed matching detections | 0 | 0 | 0 | 0 |
| False confirmations | 0 | 0 | 0 | 0 |
| Confirmed misses | 3 | 2 | 2 | 2 |
| Matching conditional witnesses | 3 | 0 | 0 | 0 |
| Missed by both evidence tiers | 0 | 2 | 2 | 2 |
| Correct scoped disprovals | 0 | 0 | 0 | 0 |
| Abstentions | 3 | 4 | 4 | 4 |
| Confirmed precision | Undefined | Undefined | Undefined | Undefined |
| Confirmed recall | 0% | 0% | 0% | 0% |
| Candidate discovery | 6/6 | 0/4 | 2/4 | 0/4 |
| Semantic modeling | 4/6 | 0/4 | 0/4 | 0/4 |
| Path exploration | 4/6 | 0/4 | 0/4 | 0/4 |
| Witness replay | 3/6 | 0/4 | 0/4 | 0/4 |
| Source verification | 6/6 | 4/4 | 4/4 | 4/4 |
| Monitored model or embedding inference attempts | 0 | 0 | 0 | 0 |

The Rich holdouts both stopped at candidate discovery. The scoped sites contain a variadic print path through renderables and a generator-based decoding path. Neither exposes an explicit in-scope assertion or a bounded standard-library protocol failure. The lack of a discovered candidate is measured separately from downstream modeling or proof. The three Humanize matches retain their conditions. The sealed manifest is `backend/evaluation_data/causal_history/output-holdout-v1.json`, with isolated results in `artifacts/p04-function/fresh-output-holdout-results.json`.

## WealthGenie and JSX

The pinned revision was `69a2470727f265d4303e4f8507eb0735a2a1ad90`. All 72 examined files verified. The ledger contains 100 assessments for 94 distinct locations. The same 40 earlier runtime anchors contain five scoped guard disprovals and 35 unresolved anchors. All 19 previously unresolved original runtime candidates are among those 35. Their first interpreter stops were six method scopes, six unresolved global bindings, three unsupported function entries, three module-execution scopes, and one nested scope.

There were 54 further locations in the latest ledger. I independently probed the 53 arithmetic or indexing locations that the scan had marked budget-exhausted. The six source files were re-attested. All 53 reached scope resolution. Thirty-two stopped at method scope, 14 at global binding, three at function entry, three at suffix binding, and one at an unsupported scope effect. None reached semantic replay. The remaining location was a numeric candidate in `ml-service/agent_evolution/feedback.py` at line 24, where replay did not reach the conversion. Across the full ledger there were five scoped disprovals, 89 unresolved locations, no conditional or confirmed findings, and zero monitored inference attempts. The verdict remains `UNKNOWN`. See `wealthgenie-stages.json` and `wealthgenie-budget-probes.json`.

The 118,127-byte `reactapp/src/RecommendationDashboard.jsx` blob verified against the same pinned revision. The earlier 65,536-byte read limit had excluded it during source acquisition. Tree-sitter JavaScript 0.25.0 and TSX 0.23.2 each report an error at byte 80,870, line 1353, column 116, where JSX prose contains a literal ampersand. Both reject a minimized literal ampersand example and accept the equivalent entity. TypeScript 5.9.3 in JSX mode parsed the original bytes with zero syntax diagnostics. The evidence supports classifying this as a grammar limitation. `jsx-independent-parser.json` records the original hash, byte offset, and minimized parser results.

## Platform qualification

- The latest focused suite passed 458 tests, including all five object and output regressions. It skipped nine Linux-only SMT tests and one Windows symlink test. `call-order-red.log` and `call-order-final-focused.log` record the reproduced evaluation-order error and its passing regression.
- The signed PostgreSQL fixture initially hit a Windows hard-link permission denial. An authorized matched retry reached the same PostgreSQL checkpoint error on both baseline and candidate. The nested scan thread started a Proactor event loop despite the outer fixture using a selector loop. The psycopg probe reproduced the driver's explicit rejection of Proactor. The test fixture now sets its existing selector wrapper on the nested scan module as well. The final snapshot passed all 10 available PostgreSQL platform tests, including signed scans and checkpoint recovery. It passed all 30 selected causal, source, and object/output tests against the disposable database. The earlier broader PostgreSQL causal selection passed 52 tests. Two live checks skipped because pgvector and Redis were unavailable. The `postgres-complete-final-candidate-call-order-final` logs record the final tests.
- The earlier frontend qualification passed 287 tests, lint, typecheck, and the HTTPS-configured production build. Frontend file hashes match between the two frozen candidate snapshots.
- Native Z3 requires the Linux worker and pinned shared library. On Windows the required gate recorded eight passes and nine setup errors with a clear unavailable-runtime reason. An authorized host check listed Ubuntu under WSL, and starting the distribution failed with `HCS_E_SERVICE_NOT_AVAILABLE`. This candidate has no verified native solver invocation, satisfiability, or solver witness replay. The existing remote workflow can qualify a published commit, and no run evaluated this unpublished snapshot. `native-z3-required.log` retains the failing required gate.
