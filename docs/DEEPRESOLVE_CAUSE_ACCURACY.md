# DeepResolve contrastive accuracy gate

The development corpus fixes 35 logical contract fixtures: 16 supported
positive cases and 19 cases requiring abstention. It checks exact cause
identifiers, evidence references, graph-order invariance, precision and
recall independently. These are authored projection-level regression cases,
not independent real-world bug labels or severity-stratified accuracy.

The route check now abstains on unresolved alternative routes and nonliteral
paths, while retaining supported literal mismatches. This is deliberately
conservative: unrelated dynamic routes may reduce coverage. Static witnesses
also expose stable cause codes. Neither search scores nor scanner severity
prove root cause.

Local isolated suite: 138 passed. The preceding real-repository workflow
passed 109 tests and eight public symbol-location probes, but established
only one static witness across 13 investigations. General root-cause
precision and coverage, held-out fault localization, repair correctness,
production isolation and parity with frontier coding agents are unqualified.

Research directions: competing hypotheses (SWE-Debate,
https://doi.org/10.1145/3744916.3787810), trusted coverage observations
(https://doi.org/10.1002/spe.2703), mutation-based localization
(https://doi.org/10.1002/stvr.1905), and repair evaluation
(https://labs.scale.com/leaderboard/swe_bench_pro_public_v2).
Any future behavioral observations must come from trusted, authorized,
isolated test infrastructure; the preview does not execute target code.
No model calls or production gate changes are introduced.
