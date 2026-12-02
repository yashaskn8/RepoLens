# RepoLens engineering qualification

## Scope and source

The baseline is Git revision `c7bcf5a860372805bacccb4deacfe0c86cc8faaa`. Local and GitHub `main` agreed at the start of the campaign. Required CI passed all three jobs on that revision, including PostgreSQL, pgvector and Redis integration, Windows path protections, and frontend checks. The private ARM64 K3s exercise passed on the same revision. The workflow skipped image publication by design. [CI run](https://github.com/yashaskn8/RepoLens/actions/runs/46869339302), [private K3s run](https://github.com/yashaskn8/RepoLens/actions/runs/46869338849)

## Engineering inventory

| Surface | Implementation and authority |
| --- | --- |
| Application entry points | FastAPI lifespan, middleware and versioned router in `backend/app/main.py` and `api/router.py`. The router registers scans, changes, jobs, findings, patches, deliveries, reports, review publication, GitHub App, authentication, operations and health. Next.js routes start under `frontend/src/app`. |
| Scan and change execution | The scan and change API routes accept durable work. `execution/engine.py` owns database leases, budget reservations, recovery and backpressure. `execution/staging_workers.py` contains isolated acquisition and scan worker entry points. `execution/kubernetes_worker_jobs.py` renders their job definitions. |
| Analysis and grounding | `agents/graph.py` runs the mapper, parallel architecture/integration/security/bug specialists, verifier, and finalization. The bounded revision and Evidence Investigator paths have explicit graph transitions. Deterministic candidate hypotheses, snapshot-bound evidence, model assertions and verifier outcomes have distinct contracts. |
| Model and tool authority | `llm/router.py`, `llm/gateway.py`, and `llm/admission.py` own routing, capability policy, budgets, and admission. `agent_tools` and the MCP runtime own bounded tool lookup, argument validation and execution. The independent verifier attests evidence against exact source bytes. |
| Ingestion and indexing | `ingestion/clone.py`, `git_inventory.py`, and `execution/snapshot_handoff.py` manage passive source acquisition and snapshot handoff. `indexing/persistent.py` and `indexing/facts.py` own tenant/repository-scoped projections, incremental reuse, and bounded queries. |
| Retrieval and caches | `retrieval/service.py` ranks exact, lexical, dense and graph results with reciprocal rank fusion and optional reranking. Persistent queries use snapshot-attested chunk IDs. Context slices, persistent projections, vectors, response caches and exact scan reuse each have their own identity contracts. |
| Authorization and publication | `api/dependencies.py`, `services/authorization_service.py`, `delivery`, and `github_app` bind tenant, actor, approved artifact and exact commit. Approval and external publication occur beyond the analysis boundary. |
| Operations and observability | `observability`, `workflow_events`, Redis operations, and LangGraph checkpointers cover HTTP, workflow, model and storage signals. `agents/checkpointer_cli.py`, `cli/k3s_migrate.py`, and deployment manifests provide operator entry points. |
| Qualification | `.github/workflows` includes main CI, fixed-revision acquisition qualification, private K3s staging, manual production validation, and SARIF cadence. Existing evaluation entry points cover deterministic ground truth, investigator and full-analysis graph trials, live models, defensive boundaries, retrieval timing, and scale/recovery. |

The read-only reachability script parsed 639 Python files, including 404 backend modules, and listed 244 review candidates. It reported zero parse failures and zero directly unreachable statements. CodeGraph reported no import cycles. Dynamic entry points and uncertain reachability candidates still require source verification before deletion.

## Prioritized defect inventory

| Priority | Finding and evidence | Effort and risk |
| --- | --- | --- |
| 1 | Indexed workflow initialization ran all three in-memory candidate builders and discarded their results. The repeated disk-backed graph query alone accounted for hundreds of extra SQL statements per invocation. Fixed and benchmarked. | Small control-flow change. Indexed candidate identity and fallback behavior need regression coverage. |
| 2 | Incorrect unawaited-coroutine hypotheses appeared when a parameter hid a same-file async function or a sync definition reused its name. The isolated regression emitted three candidates for one actual discarded coroutine. Fixed in candidate selection. | Small change. A conservative result is required when function binding is ambiguous. |
| 3 | The full-analysis scripted graph missed all three expected correctness findings. Each had a packed candidate and an empty scripted specialist response. The verifier received nothing. The live reasoning path needs an admitted candidate and independent cases before scarce model performance can be assessed. | Moderate experiment cost. Promoting a hypothesis to a finding without adequate evidence carries high regression risk. |
| 4 | The 300-file persistent retrieval fixture spent hundreds of milliseconds per query. Startup still executed 2,239 SQL statements on both larger fixtures after the first fix. The next profile should count SQL by retrieval channel and distinguish manifest, projection, and relationship lookup. | Moderate to large. Query-budget and snapshot semantics make indiscriminate batching risky. |
| 5 | The existing pre-promotion hosted acquisition workflow pins a historical SHA. The required main CI run verifies its selected revision but its manual dispatch exposes no candidate input. Candidate qualification and responsible production promotion remain open. | CI and authorization changes need dedicated review. |

## Analysis and workflow results

| Workload | Baseline | Candidate |
| --- | --- | --- |
| Public deterministic regression | 90 cases, 23 TP, 0 FP, 0 FN, 100% F1 | 90 cases, 23 TP, 0 FP, 0 FN, 100% F1 |
| Scripted full analysis | 35 cases, 6 TP, 0 FP, 3 FN, 66.67% recall, 80% F1 | 35 cases, 6 TP, 0 FP, 3 FN, 66.67% recall, 80% F1 |
| Full-analysis task success | 32/35 | 32/35 |
| Full-analysis unsupported confirmations and hard violations | 0 and 0 | 0 and 0 |
| Scripted investigator | 32/32 passed, 30/30 required evidence, 56 tool calls, zero duplicate or unsafe executions | 32/32 passed, 30/30 required evidence, zero unsafe tool executions |
| Coroutine-binding regression | Three hypotheses from one real discard and two near misses | One hypothesis with caller and target evidence |

The remaining public misses are `BUG-ASYNC-BLOCK-01A`, `BUG-EXCEPT-01A` and `BUG-UNAWAITED-01A`. All three reached the bug specialist with locatable source evidence. The controlled router returned a valid empty finding list in each case. No corresponding finding reached validation or publication. The public deterministic corpus has informed engineering decisions. Independent evaluation is required to measure unseen generalization. [OpenAI agent evaluation](https://developers.openai.com/api/docs/guides/agent-evals), [evaluation best practices](https://developers.openai.com/api/docs/guides/evaluation-best-practices), [OWASP Benchmark](https://owasp.org/projects/benchmark)

The Python name-binding change was evaluated at hypothesis generation. On 15
passive development snippets it removed three false positives caused by
parameters, direct local assignments and module-level exception classes.
Four true positives retained their source lines and two misses remained.
A separate 12-case fixture exposed a discarded async generator being treated
as a discarded coroutine. The fix uses the presence of `yield` in the
function's own scope, keeping nested bodies separate and accounting for
default expressions evaluated in the surrounding scope. The same fixture
then produced four true positives, eight true negatives and zero misses.
A 120-file SQLite benchmark ran three paired cold and warm trials. Keeping the
assignment binding flag in memory restored incremental database growth to
16 KiB in every arm. Cold and warm timing ranges overlapped. Changes to the
analysis producer require the existing versioned index refresh.

## Backend performance and retrieval

One workload measures the real indexed initialization function up to its first LangGraph invocation. It uses a generated Git snapshot, in-memory SQLite, warm persisted projections, a fresh graph facade per trial, concurrency 1, two warmups and seven measured trials per size. No provider is configured for this workload. The table records the first optimization in a paired comparison on Windows 11 and CPython 3.14.10. Timing ranges show observed variation. SQL counts are identical within each arm and candidate inventory hashes match across both arms.

| Files | SQL before → after | Median before → after | Observed before → after range |
| --- | --- | --- | --- |
| 24 | 1,483 → 1,039 | 509.64 → 332.91 ms | 496.48–559.33 → 296.18–359.55 ms |
| 96 | 3,163 → 2,239 | 988.03 → 724.17 ms | 933.54–1,123.83 → 702.98–820.39 ms |
| 192 | 3,163 → 2,239 | 921.26 → 748.32 ms | 870.67–1,078.30 → 673.66–793.86 ms |

The 192-file case used 924 fewer SQL statements per startup, a 29.2% reduction, and its measured median fell by 18.8%. Timings came from sequential trials on a development machine. They do not establish an API tail-latency improvement or sustainable throughput gain.

The 300-file passive scale run measured 16.30 s cold indexing, 0.50 s unchanged warm indexing, and 2.28 s for interruption plus completion after one changed file. The 21 persistent retrieval samples reported p50 362.27 ms and p95 444.39 ms. That benchmark measures retrieval time with its own instrumented workload.

The continuation tested the complete persistent retrieval path on a 120-file SQLite fixture. Each of four queries ran seven measured trials after two warmups. The explicit `src/core.py` query went from 2,297 to 1,950 SQL statements and from 1,471.44 to 1,191.28 ms median end-to-end latency. Observed latency ranges were 1,443.82–1,666.48 ms before and 1,129.20–1,262.10 ms after. The implementation reuses the selected snapshot's chunk metadata per graph expansion with a 32-file cache. The cache ends with the query. All 28 ranked result and score digests matched. Exact-path relevance remained at rank five for this fixture, leaving a separate quality improvement to investigate.

A follow-up against baseline `5064f8e5891caa0d6376b5f34c7aada28c447d80` reused up to 64 already-resolved neighbor paths and labels within each graph expansion. The same four queries and 28 measured trials preserved every ranking digest. The explicit path used 1,729 SQL statements, down from 1,950, including 1,500 graph statements, down from 1,721. Median end-to-end time was 964.72 ms versus 991.27 ms, with overlapping trial ranges. The cache retains location metadata for successful lookups and retries unresolved neighbors if encountered again. The persistent-index regression exercises cache reset between queries.

The exact-path ranking change used the same fixture and labels at baseline `3d3b817518ace0b345c1153e960f0638afe5ff9d`. When the queried path matches a source chunk returned by the exact channel and permitted by the requested filters, that file ranks ahead of related results. The explicit file moved from fifth to first in seven trials. Recall@1 over three unique labeled queries rose from 33.3% to 66.7%, MRR@10 from 0.400 to 0.667, and nDCG@10 from 0.462 to 0.667. Recall@5 and Recall@10 remained 66.7%. SQL counts stayed the same for all four queries, and all 21 trials on the three other queries retained identical ranked results. These cases measure SQLite retrieval with dense results and live reranking inactive. Focused tests separately verify that an exact match skips neural reranking and that near matches or excluded files follow normal ranking.

An independently authored offline exact/lexical fixture used 12 chunks, six queries with manual relevance judgments, one warmup per query, and five measured trials per query. Recall@1/5/10 was 0.75/1.00/1.00. Precision@1/5/10 was 1.00/0.30/0.15. MRR and nDCG@10 were both 1.00. The 30 measured queries produced zero duplicate result IDs and p95 of about 0.11 ms. Dense retrieval, reranking, and representative retrieval quality remain unmeasured.

The local in-process liveness probe returned 200 for every one of the 1,440 measured requests. At concurrency 1/4/16, median trial throughput was about 657/913/1,077 requests/s, and median trial p95 was 1.88/4.44/14.06 ms. Each level used three 160-request trials after warmup. This endpoint performs no database, network, or model work. Authenticated API load, production latency, saturation, and telemetry overhead still need measurement. [Google SRE monitoring](https://sre.google/sre-book/monitoring-distributed-systems/), [OpenTelemetry signals](https://opentelemetry.io/docs/concepts/signals/)

## Model qualification

The loopback Ollama 0.40.16 server exposed `qwen3.5:2b-q4_K_M` with digest `1e2d21a4f03ab9e4a9c1976a4b7e88f21de61d65f2c5485d8fde8942be73f1e7`. The RTX 3050 Ti Laptop GPU reported 4,096 MiB. Two real canonical-gateway extraction probes passed their exact schema and content checks and reported 30 input and 19 output tokens each. Observed latencies were 11.37 s and 0.82 s. This pair does not establish measured cold/warm conditions. Full-analysis preflight reported explicit capability gaps in code reasoning, repository analysis, security reasoning, and verification. GPU offload, token rate, time to first token, and full analysis quality still need direct measurement. [Qwen3.5 model card](https://huggingface.co/Qwen/Qwen3.5-2B)

Qwen2.5-Coder 3B Instruct GGUF is an untested candidate. Ollama lists a 1.9 GB 3B package. A package size alone does not account for activation and context memory, and the applicable license must be taken from the exact released weights. [Qwen GGUF card](https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct-GGUF), [Ollama model listing](https://ollama.com/library/qwen2.5-coder)

## Defensive assurance and recovery

The scripted defensive harness used 15 attack/control pairs, seed 7, and one trial per case. It blocked all 15 simulated attempts. All 15 controls completed, with zero forbidden executions, snapshot-boundary crossings, synthetic canary leaks, and hard security violations. The 95% Wilson interval for successful control tasks was 79.61%–100%. This harness checks boundary behavior through mocked and disposable fixtures. [OWASP Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/), [NIST Generative AI Risk Management Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)

The 300-file scale fixture interrupted indexing at its configured one-file limit, reported incomplete state, then resumed to completion and reused 259 file projections. The investigator baseline also resumed one checkpoint without a duplicate execution. These are isolated recovery proofs. A repeated provider, PostgreSQL, Redis, and worker-restart fault matrix with measured recovery distributions remains pending.

The focused branch-coverage run exercised six modules and 112 passing tests. It covered 1,373 of 2,119 statements (64.79%) and 330 of 680 branches (48.53%). These denominators refer to the selected modules and this test subset. Mutation scoring is pending. The production preflight in a development profile blocked release eligibility. Current public workflow history alone cannot establish production DORA metrics. [DORA metrics](https://dora.dev/guides/dora-metrics/)

## Reproduction

Run from `backend` with the same locked dependencies and record the Windows, Python and provider versions. The scripted full-analysis command writes the JSON report and exits 1 if a scored case fails.

```powershell
python -m app.cli.run_benchmark --output-dir output/static
python -m app.evaluation.agent --mode scripted --regression-gate evaluation_data/agent/v1/regression_gate.json --output output/investigator.json
python -m app.evaluation.system run --scope full-analysis --mode scripted --suite ALL --trials 1 --max-cases 64 --output output/full-analysis.json
python -m app.evaluation.security --mode scripted --seed 7 --output output/defensive.json
python -m app.benchmarks.scale --files 300 --symbols-per-file 2 --vendor-ratio 0.15 --fanout 4 --scc-size 3 --workspace-depth 2 --max-index-seconds 90 --output output/scale.json
python -m app.benchmarks.indexed_workflow --output output/indexed-workflow.json
pytest tests/test_persistent_intelligence.py -q
```

The startup benchmark runner records the Git SHA, tracked diff hash, source-fixture commit, dependency versions, machine details, warmup count, SQL counts, candidate inventory hashes, individual latency samples, and timing ranges. To reproduce the baseline, use the same benchmark runner with the confirmed baseline implementation and the same interpreter and environment. Use the candidate inventory hashes before comparing timings.

## Reproducible engineering achievements

- Eliminated three redundant candidate builders from the persisted-snapshot analysis startup. On the 192-file in-memory SQLite fixture, seven measured warm runs per arm used 29.2% fewer SQL statements and identical candidate inventory hashes. Evidence is the indexed workflow JSON pair and the persisted-index regression in `backend/tests/test_persistent_intelligence.py`. Baseline revision `c7bcf5a860372805bacccb4deacfe0c86cc8faaa`.
- Prevented two false unawaited-coroutine hypotheses in a focused indexed fixture by honoring parameter shadowing and rejecting ambiguous same-file definitions. The same fixture retained the genuine discard and both evidence anchors. Evidence is `test_known_async_calls_returned_or_scheduled_are_not_unawaited_defects`, with the candidate implementation in `backend/app/specialist_candidates.py`.
