# Bounded investigation qualification

## Release decision

Blocked. The workspace is an unpublished derivative of main at
`40c544b46084821fa61d470fd8d784d7bad56e04`. The [hosted P06 run](https://github.com/yashaskn8/RepoLens/actions/runs/48828142528)
tested a different overlay, SHA-256 `9eac5d5cf418c797441da3872890547956b6f7ab2551ddb0ab2e066be8a43cb4`.
It recorded 0/9 confirmed positives, zero false positives, five matching
conditional results, 13 abstentions, zero inference attempts, zero hard
violations and full source verification. The original gate still requires
at least three confirmed positives with those safeguards. These figures do
not measure the current workspace.

## Reproduced failure mechanisms

| Boundary | Observation before the change | New behavior and test |
|---|---|---|
| Repository scheduling | Six files filled all 24 result slots. File seven was never read. | Python runs its bounded observations before applying the display cap. With one slot, the second function’s zero divisor survives the first routine observation. Stable evidence ordering retains the strongest 24 across files. The pinned seven-file fixture reaches the last file and verifies its documented arithmetic exception. |
| Inventory order | Sorted-prefix traversal missed the final source in 101 files. | When the inventory exceeds the work allowance, sample both ends and bisect the remaining intervals breadth first. The test reaches the last file in 72 dispatches. The other 29 remain outside coverage. |
| Function order | Twenty earlier subscript lines hid a later arithmetic failure. | Rotate across top-level scopes under the same four path attempts. The test reaches the final function and counts 17 skipped lines. Class bodies share a scope. |
| Dependency traversal | A cross-module arithmetic candidate disappeared after eight unresolved details. Even an attempted operation could fall outside a truncated ledger. | Derive slice work from actual path events and retained evidence. Deduplicate by source path and line, share four attempts across importing files within each evidence tier. The three-file test recovers both imported computations while retaining UNKNOWN. |
| Navigation | A legitimate incoming graph edge without line metadata raised a key error that cleared verified evidence. | Omit uncitable edges with a limitation and deduplicate identical locations and relationships. Preserve the snapshot recheck and fail-closed authority handling. |
| Candidate evidence | First arrivals displaced later stronger evidence. | Keep verified and disproved assessments ahead of conditional and unresolved records. Count discarded records. The two-slot test retains the verified and conditional rows. |
| Answer composition | Ten detail slots could all be taken by routine events. Nested exception contracts lacked a citation. | Put coverage and limitations first and cite the documented contract. A simulated parent timeout remains visible and unresolved. |
| Python scope | A later class prevented replay of an earlier closed integer function. | Check dynamic declarations at definition time for eager annotations. Keep whole-module checks for runtime external loads, rebinding, namespace mutation and explicit shadowing. Direct-call witnesses remain conditional. |
| Retrieval | A deterministic request invoked lazy vector setup. | Skip dense setup, model selection and neural reranking at runtime construction and retrieval. Test explicit adapters, ambient configuration and lexical results. Production settings reject hybrid, local-only, local LLM and local embedding configurations. |

The main limits remain 2,400 inventory entries, 72 source attempts, 2 MiB
of verified source and a cooperative 90-second deadline. A dispatch counts
an engine invocation, including unsupported syntax. A support file read for
a slice can count toward verification without receiving a full dispatch.
The sealed inventory flag records index completeness. It does not certify
that all files, functions, paths or semantic operations were explored.
Candidate omissions and omitted hypotheses count different events.
The source-index lookup for incoming relationships remains limited to four
roots. A slice establishes a static dependency, never the actual cause of
an incident. The current worklist is neither exhaustive nor a severity oracle.

## Independent historical evaluation

Two external fixes were selected by their public commit descriptions. The
evaluator fetched parent and child bytes separately, checked Git blob hashes,
and called the Python source analyzer with one revision at a time. It neither
executed the target nor passed the change description or corrected text to
the parent analysis. This is an exposed development comparison, not a blind
holdout or an end-to-end acquisition benchmark.

* [LCM parent, lines 18–20](https://github.com/TheAlgorithms/Python/blob/d9027b034699aa60f3e89e1344211b686274af27/maths/least_common_multiple.py#L18-L20)
  changed from annotation abstention to a conditional modulo-by-zero replay
  for positional inputs 0, 0. The first operand of the short-circuit expression
  fails before the second can be evaluated. The [corrected guard](https://github.com/TheAlgorithms/Python/blob/4aca14b650a238e4906c3d753b075cc324774e67/maths/least_common_multiple.py#L24-L28)
  yielded no matching witness. The imported GCD path is unresolved. The parent
  examples specify positive operands only. No independent zero-input output
  contract was assumed.
* [Polynomial interpolation parent](https://github.com/TheAlgorithms/Python/blob/7a924bb5fc2d80b673962712876117af2cff04cb/linear_algebra/src/polynom_for_points.py#L68)
  requires reasoning about matrix elements, pivot state and later comprehension
  bindings. The [corrected implementation](https://github.com/TheAlgorithms/Python/blob/4419a027efe8fe5d193d9322631228a101362e63/linear_algebra/src/polynom_for_points.py#L69-L81)
  introduces additional scope and anchor limits. Both abstain. No safe result
  is inferred from either abstention.

| Exposed evaluation | Parent observations | Corrected observations | Confirmations |
|---|---|---|---|
| Before scope correction | 0/2 matched | 0/2 matched | 0 |
| After scope correction | 1/2 conditional | 0/2 matched | 0 |

The four final analyzer calls took 14.11, 24.55, 23.48 and 26.86 ms in
parent/child order, with a peak of 600,462 traced Python allocation bytes
across these individual measurements. Samples include tracing overhead,
exclude download and persistent indexing, and cannot establish throughput.
All four blobs matched. The instrumented inference entry points recorded
zero calls. Precision is undefined with zero confirmed results. Both parent
cases are missed under confirmed-only scoring. The two corrected abstentions
do not establish correctness. Severity recall, empirical repair accuracy and
incremental speedup are unmeasured.

## Capability inventory

| Area | Evidence and qualification state |
|---|---|
| Durable repository inventory and graph | **TESTED**. PostgreSQL 17 with pgvector disabled passed six persistence, migration round-trip, savepoint, enqueue and dispatch tests. Persistent graph defaults bound nodes and edges to 512 and 2,048 respectively. |
| Causal chat, approval, cancellation, source verification | **PARTIAL**. Disposable PostgreSQL run passed 36 causal and chat tests including mixed-storage fixtures. Two separate A2A connection and approval checks passed. Navigation is subordinate to the source pin. |
| Analysis and adaptive evidence | **PARTIAL**. Existing facts bind source digests. Neither a source-bound fact nor an adaptive ranking supplies a missing application contract. No adaptive policy promotion was performed. |
| Arithmetic and solver | **PARTIAL**. Focused scope, replay, exception and SMT suite passed 133 with 12 native skips. Linux worker uses a bounded process, a 75 ms solver limit and 40,000 resource units. Parent timeout, invalid models and solver failures stay unresolved without a separate supported witness. No Windows solver substitution. |
| Model-free runtime | **TESTED** at retrieval and production settings boundaries. 37 boundary and hybrid regression tests passed. Development compatibility adapters and scripted tests still exist. No global inference-free certification across all features. |
| Patch generation and verification | **FAILED** on the Windows offline remediation case. The async sleep patch reached verification. The sole failing check reported was check 10. OSV reported a no-package condition. There is no evidence that this was a syntax failure or that scanner coverage was clean. The patch remained rejected. |
| Frontend and visualization | **PARTIAL**. 287 unit tests and the type check passed. The build rejected the local origin and passed with the CI setting `https://api.example.com`. No new live browser or remote integration acceptance performed. |
| Production acquisition and scanner isolation | **BLOCKED**. The live local release preflight returned PRODUCTION_CONFIGURATION_REQUIRED. Quotas, egress, signed worker admission and staging enforcement cannot be attested by this run. |
| Operations | **UNVERIFIED** for live backup/restore, failover, tenant separation in deployed infrastructure, observability under sustained load and external GitHub delivery. No delivery was attempted. |

## Backend regression reconciliation

The Windows full run recorded 3,633 passes, 77 failures, seven errors and
58 skips. It preceded the final scheduling and fixture changes. Matching
the 84 failing test identities against targeted rechecks gave 64 passes
and 20 continuing failures. The rechecks include host filesystem retries
and 39 scripted tests recovered after restoring the adaptive fixture’s
environment before clearing cached settings. These are overlapping runs,
not a clean full run of the final tree.

The 20 comprise two end-to-end patch failures and 18 mock delivery
failures. All 18 instrumented delivery tests returned FAILED for
`check_10_scanners_clean` with OSV in its details and NEEDS_REVIEW for
`check_9_finding_remediation`. The two patch tests also failed check 10.
The observation hook returned the original verification result unchanged.
This locates a shared upstream gate. It does not determine whether delivery
would succeed after verification. Only the separate lifecycle trace
identified the no-package condition. A comparable scan with valid
dependency evidence is still required before judging the patch.

The final retention and investigation selection passed 109 tests.
The disposable PostgreSQL run used mixed-storage fixtures and shut down
cleanly. The separate opt-in remediation lifecycle failure is outside the
20 failures. The local reconciliation is in
`artifacts/architecture-check/qualification.json`. No local evidence
supersedes the frozen historical qualification.

## Reproduction and scope

Use the existing backend environment. The focused scheduling regressions
are in `tests/test_causal_investigation.py`. The additional annotation case
is in `tests/test_deepresolve_function_scope.py`. The results and public
pair evaluator remain local under `artifacts/architecture-check/`.
The PostgreSQL runs used fresh loopback-only databases with ephemeral
credentials. The tests created local fixture commits in disposable directories.
No repository under analysis was imported or run by the paired evaluator.
Do not add captured logs, temporary databases or credentials to an overlay.

## Research and adoption decisions

These are engineering trade-offs, not comparative accuracy measurements.
No new tool or license dependency was introduced.

| Approach and reference | Decision, cost and limitations |
|---|---|
| [KLEE search strategies](https://klee-se.org/docs/options/), [Clang worklists](https://clang.llvm.org/docs/DataFlowAnalysisIntro.html) | Use deterministic interleaving and deduplicated sites. Coverage improves for some orders and can regress for other orders. Full symbolic exploration grows with path count. |
| [Interprocedural reachability](https://www.cs.odu.edu/~cmo/classes/old/cs791sp05/readings/RepsHorwitzSagiv95.pdf), [Infer summaries](https://fbinfer.com/docs/next/separation-logic-and-bi-abduction/) | Reuse the scoped slicing and per-query module cache. Context sensitivity separates calls. Reusable summaries would require binding, exception, alias and transitive revision keys. A path and line alone cannot key a semantic result. |
| [Frama-C Eva](https://www.frama-c.com/fc-plugins/eva.html), [CEGAR](https://www.cs.cmu.edu/~modelcheck/onr/pubs/abstraction03clarke.pdf), [Z3](https://z3prover.github.io/papers/programmingz3.html) | Use abstract ranges and constraint solving for candidates. Widening or branch unions can lose correlations. Retain bounded concrete replay and independent admission. Z3 stays optional and Linux-bound. |
| [CodeQL](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/about-the-codeql-cli), [Semgrep](https://semgrep.dev/docs/writing-rules/data-flow/data-flow-overview), [SonarQube](https://docs.sonarsource.com/sonarqube-server/), [Coverity](https://www.blackduck.com/static-analysis-tools-sast/coverity.html) | Graph and rule findings can guide search. They are not correctness oracles. Whole-project databases and hosted products add deployment cost. Product-specific commercial and redistribution rights need separate review. |
| [Ruff](https://docs.astral.sh/ruff/), [Pyright](https://github.com/microsoft/pyright), [CrossHair](https://crosshair.readthedocs.io/en/latest/how_does_it_work.html) | Cheap syntax checks and type information help prioritize work. Python symbolic execution needs isolation beyond passive analysis. Do not import submitted programs. |
| [LibCST](https://libcst.readthedocs.io/en/latest/), [OpenRewrite](https://docs.openrewrite.org/concepts-and-explanations/lossless-semantic-trees), [GenProg](https://squareslab.github.io/genprog-code/experiments/), [SemFix and Angelix](https://abhikrc.com/projects/Repair/) | Reuse typed transformations with explicit scope. Broad synthesis and candidate execution are expensive and can overfit tests. Keep independent patch checks and human approval. |
| [Defects4J](https://github.com/rjust/defects4j), [BugsInPy](https://github.com/soarsmu/BugsInPy) | Borrow paired-revision evaluation. Dataset licenses, target project licenses and reproducibility requirements must be checked before redistribution. |

## Operational boundaries

The [older A2A job](https://github.com/yashaskn8/RepoLens/actions/runs/48826291949/job/150128292274)
recorded an invalid savepoint on reconnect. It did not uniquely establish
the initiating invalidation. The existing local fixture uses a file-backed
database and independent task and setup connections. Both ownership and
approval tests passed. [SQLAlchemy transaction ownership](https://docs.sqlalchemy.org/en/20/orm/session_transaction.html)
remains distinct from application authorization.

PostgreSQL is still needed for production persistence and recovery. The
deterministic lexical and graph path does not require pgvector. Retain its
optional integration tests for deployments that explicitly use that index.
No vector extension was provisioned locally.

Linux [cgroups](https://docs.kernel.org/admin-guide/cgroup-v2.html),
[namespaces](https://man7.org/linux/man-pages/man7/namespaces.7.html),
[seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) and
[filesystem quotas](https://docs.kernel.org/filesystems/quota.html) address
distinct resource and isolation problems. A [sandbox runtime](https://gvisor.dev/docs/architecture_guide/intro/)
alone proves none of the required operational controls. Require the signed
worker evidence and live staging acceptance in the release checklist.
Neither a developer machine nor an offline preflight attests those controls.
