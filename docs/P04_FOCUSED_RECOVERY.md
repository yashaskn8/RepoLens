# RepoLens P0.4 focused accuracy recovery

Work is local on `main`, based on `cba362debe3f64b312a94f16fa2db600060435c1`. The preceding [function-level qualification](P04_FUNCTION_LEVEL_QUALIFICATION.md) records the earlier snapshots. This pass isolated file routing, one stateful clock failure, and one legacy database fixture failure.

## Streamlink normal investigation

The ordinary repository scan reached its 72-file bound while `src/streamlink_cli/utils/progress.py` was at position 262. A file-targeted diagnostic verified the source and discovered line 288, but earlier primitive anchors used the replay budget. A direct probe then rejected `Progress.update` at the top-level function selector's method boundary. The existing object interpreter is scoped to resource operations and supplies no clock-history path.

The correction uses the existing pinned postings lookup to give bounded-deque Python files a small share of the existing scan budget. The exact Git blob and line evidence are verified through the normal read before reasoning. The clock-history slice reuses primitive evaluation and models a bounded deque and one clock reading per serial call. It derives the initial limit and threshold from the declared constructor defaults, preserves history across calls on the same receiver, and evaluates the source guard before evaluating the divisor. Assumptions include a successfully constructed receiver, ordinary standard-library bindings, a clock with repeated readings, and unmodeled output completing without changing the tracked state.

| Independent input to the normal scan | Before the routing change | Reviewed local candidate |
| --- | --- | --- |
| Buggy `90d1095eedf99ee2080c6c52a062936fe0de4c02` | File outside the budget | Second verified file. Conditional `ZERO_DIVISOR` at line 288 on update 8. |
| Fixed `d56f3ece1d91b88209f3461ddae017a66c630863` | File outside the budget | Second verified file. Equal-clock path replay completed without a failure witness. |

Both reviewed runs used the normal unscoped entry point with 72 examined files and zero monitored inference attempts. The scorer held the expected path, range, function, and cause until after the run. The buggy witness was generated and replayed twice against the same pinned source. One development case moved from a miss to a conditional detection. Confirmed recall and release qualification remain open. [Upstream Streamlink correction](https://github.com/streamlink/streamlink/pull/6498) · [Reviewed results](../artifacts/p04-accuracy/streamlink-reviewed.json)

An independent hand-written replay checked both pinned blobs and verified the source guard, 80-slot deque, and eight-sample threshold. Eight equal readings raised `ZeroDivisionError` on the buggy logic and passed the corrected logic. Advancing-clock inputs passed both. The hand-written harness executes its own reconstructed computation. Repository source was read as data. [Manual replay](../artifacts/p04-accuracy/manual-streamlink-replay.json)

## WealthGenie scope and engine routing

Both the original route audit and the reviewed scan used revision `69a2470727f265d4303e4f8507eb0735a2a1ad90`. The original audit observed one entry into the resource dispatcher for `agent_evolution/runner.py`, and zero calls into its object interpreter because the dispatcher found no supported operation anchor. The 53 extra probes explicitly invoked the primitive path interpreter. That path does not fall back to the object interpreter when method selection fails. The object interpreter models allowlisted resource operations in a closed source subset, and routing arbitrary method arithmetic through it would still lack the necessary receiver and external binding evidence.

The trace captured the actual rejecting frame of `select_function` in `backend/app/agent_runtime/deepresolve_function_scope.py`. The table uses file paths relative to WealthGenie's `ml-service/`. Global binding rejection is a set check over the whole statement prefix, so the entire rejected set is recorded.

| Source candidate | Source scope and first blocker | Engine line |
| --- | --- | ---: |
| `agent_evolution/cli.py:26` | `_safe_path` has required keyword-only argument `must_exist` at line 15. | 87 |
| `agent_evolution/cli.py:92` | `_run` prefix requires `FileExistsError`, `FileNotFoundError`, `ValueError`, `_open_input`, `_safe_path`, `json`, `os`, `stat`, `str`, and `validate_gepa_input`. | 116 |
| `agent_evolution/feedback.py:21` | `build_feedback` requires keyword-only `candidate_id`, `score`, `objectives`, and `failures` at line 19. | 87 |
| `agent_evolution/feedback.py:25` | Same signature gate in `build_feedback` before the read of `failures`. | 87 |
| `agent_evolution/gepa_optimizer.py:49` | `extract_prompt_instructions` contains a lambda at line 46. The nested-scope guard precedes binding analysis. | 96 |
| `agent_evolution/runner.py:135` | `_BudgetedDspyLM.__call__` is a method. The route stops before evaluating the `kwargs` subscript. | 79 |
| `agent_evolution/runner.py:144` | Same method scope before evaluating the history slice bound `start`. | 79 |
| `lexical_embedding.py:23` | `tokenize_subwords` requires the module binding `re` in its prefix. | 116 |
| `lexical_embedding.py:35` | `stable_lexical_embedding` prefix requires `ValueError`, `bool`, `hashlib`, `int`, `isinstance`, `math`, `np`, and `tokenize_subwords`. | 116 |
| `llm/config.py:13` | A module-time operation uses `BASE_DIR` outside a function frame. | 80 |
| `llm/config.py:14` | A second module-time operation uses `BASE_DIR` outside a function frame. | 80 |
| `llm/config.py:42` | The `LLMConfig` class body evaluates `LLM_STORAGE_DIR` outside a function frame. | 80 |
| `llm/dataset/cleaner.py:75` | `deduplicate_samples` prefix requires `clean_text`, `hashlib`, `set`, and `str`. | 116 |
| `llm/evaluation/evaluator.py:41` | `LLMEvaluator.evaluate_sample` is declared `@staticmethod`. Its class-contained function is rejected before reading `rouge_scores`. | 79 |
| `llm/evaluation/evaluator.py:42` | Same static method scope before evaluation of the second score statement. | 79 |
| `llm/evaluation/metrics.py:23` | `_get_ngrams` calls `tuple` and the primitive scope allowlist cannot bind it. | 116 |
| `llm/evaluation/metrics.py:24` | The same `tuple` binding is required by the prefix before the `counts` update. | 116 |
| `llm/inference/conversation.py:27` | `ConversationHistory.add_message` is a method. The route stops before binding `self.messages` or `self.max_history_turns`. | 79 |
| `llm/inference/rag_integration.py:35` | `RAGLLMPipeline.query` is a method. The route stops before binding `response.metrics`. | 79 |

The 53 extra probes stopped at method scope 32 times, unsupported global bindings 14 times, function signatures three times, suffix-comprehension binding three times, and a scope effect once. The [per-anchor trace](../artifacts/p04-accuracy/wealthgenie-routing.json) includes each exact source and engine location, referenced bindings, declaration sites, and the first rejecting condition. The [source signatures](../artifacts/p04-accuracy/wealthgenie-source-signatures.json) record decorators and actual keyword-only parameters. A fresh pass verified 72 files, matched the same five guard proof objects, produced zero failure witnesses for the 19 originals, and returned `UNKNOWN`. [Preservation evidence](../artifacts/p04-accuracy/wealthgenie-post-routing.json)

## Model-free comparison

Eight owned Python fixtures covered one defective and one corrected case for arithmetic, clock history, a closed stream, and nested scope. The fixtures were authored for the comparison. Hypothesis received a finite input strategy and the failure predicate. CrossHair received explicit PEP 316 entry-point contracts. RepoLens analyzed the fixture sources with the normal per-file dispatcher. Each reported witness was replayed concretely with the same inputs.

| Tool | Defects found and concretely replayed | Defect claims on fixed cases | Unsupported or inconclusive | Incorrect safety confirmation | Wall time for eight cases | Added packages in isolated environment |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RepoLens | 2 of 4, both conditional | 0 | 5 | 0 | 4.10 s | 0 |
| Hypothesis 6.173.0 | 4 of 4 | 0 | 0 | 0 | 2.95 s | 2, about 3.26 MB |
| CrossHair 0.0.117 | 3 of 4 | 0 | 0 reported | 1 | 8.34 s | 11, about 29.27 MB |

The timings include cold starts, and the CrossHair total includes its CLI process launches. CrossHair returned a bounded confirmation on the defective closed-stream fixture. Hypothesis supplied concrete inputs that raised `ValueError` on the same fixture. These results support using property-based replay on owned fixtures. Both comparison packages remain isolated from the RepoLens runtime. [RepoLens output](../artifacts/p04-accuracy/comparison-repolens.json) · [Hypothesis output](../artifacts/p04-accuracy/comparison-hypothesis.json) · [CrossHair output](../artifacts/p04-accuracy/comparison-crosshair.json)

## Regression and PostgreSQL fixtures

An evaluation-order test reproduced an incorrect conditional result when an early assignment loaded an unbound name. The clock slice now accepts only known output bindings. It resolves the selected call's callee before evaluating the division argument and preserves branch-local binding order. The red recording shows the original failure. The reviewed tests passed two focused cases and 35 causal and source-index regression cases from a disjoint selection. [Red test](../artifacts/p04-accuracy/clock-history-unbound-red.log) · [Reviewed focused tests](../artifacts/p04-accuracy/clock-history-reviewed.log) · [Causal and source regression](../artifacts/p04-accuracy/causal-source-regression.log)

The earlier matched backend run recorded 3,596 passes, 38 failures, 55 skips, and seven errors. Eighteen failures shared a separate fixture defect. Their mocked legacy agents resolved finding lineage through the application's default database while pytest built the schema in an isolated catalog. A diagnostic redirected only the lineage session and passed one representative test from each affected module. The opt-in fixture now creates normal lineage sessions on the test's transactional connection. All 18 previously failing tests passed with their real validation and existing provider mocks. The other 45 tests in those four modules passed in a separate selection. Production lineage handling stayed outside this correction. [Four-case diagnostic](../artifacts/p04-accuracy/legacy-lineage-probe.log) · [Rerun of 18 failures](../artifacts/p04-accuracy/legacy-lineage-fixed.log) · [Remaining module tests](../artifacts/p04-accuracy/legacy-lineage-other-tests.log)

The existing Windows signed PostgreSQL fixture uses selector loops in the dispatcher and nested scan thread. Its prior qualification passed 10 PostgreSQL platform tests and 30 causal and source tests. The two live pgvector and Redis checks were skipped. That earlier result remains scoped to its recorded snapshot. The current work used focused reruns. The staging worker writes its result through the same hard-link operation denied in the Windows sandbox. The historical staging logs establish missing or failed output and leave the exact failing statement unverified. Other historical full-suite failures remain documented in the [matched comparison](../artifacts/p04-function/candidate-object-final-retry-regression-classifications.json).

## Native Linux qualification

The existing [published qualification run](https://github.com/yashaskn8/RepoLens/actions/runs/48465048288) succeeded at `cba362debe3f64b312a94f16fa2db600060435c1`. GitHub returned success for the native SMT provisioning step and the isolated qualification job. Detailed run logs were restricted by the repository's permissions.

The published workflow checks out a GitHub revision and its dispatch definition accepts no source overlay. The local backend and workflow files were frozen against that base commit in a verified 44-file overlay. The receipt binds every included file and the archive by SHA-256. The local candidate remains unqualified for native Z3 because an authorized Linux execution path accepting this exact overlay is unavailable. The overlay stays local. [Overlay receipt](../artifacts/p04-accuracy/native-candidate-overlay-receipt.json)
