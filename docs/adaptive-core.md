# Adaptive deterministic core — experimental branch

This initial vertical slice is intentionally **operator-local and advisory-only**. It is not an autonomous production learner, a tenant-authenticated HTTP service, or a replacement verifier.

Audit decisions:
- RepoLens's existing verifier is the sole confirmation authority; do not connect learned hypotheses directly to it.
- Source alone cannot supply labels. Operator-reviewed examples require review evidence digests; these are references, not cryptographic reviewer authentication.
- Use a finite, typed literal-return fact vocabulary before considering solvers or external graph frameworks.
- No raw source, source names, literal values or paths are stored. Scope keys are namespacing only; secure local file permissions and trusted operator access are required.
- Development and validation repository, source and review digests must be disjoint. This is a mechanical check, not independent custody. Repeated validation tuning invalidates holdout status.
- Candidate search considers at most seven conjunctions. Matching only emits ADVISORY_ONLY; it proves no defect.
- Append-only observations, proposals, qualification records and activation history bind rule versions. Rollback reactivates a previously qualified version as a new record. Database administrators can alter the local store; this is not a tamper-proof audit log.
- Explicit operator invocation is required for activation; an approval digest is a reference, not authentication.

Use `python -m app.cli.adaptive_learning --help` from backend. Supply an operator-owned SQLite database and 64-hex scope digest. Extract from an authorized pinned source snapshot with the expected SHA-256, then independently review facts. Record JSON examples with fact, label (positive/negative/ambiguous), review_digest and partition (development/validation). Propose before revealing validation labels. Have a separate custodian compute the exact validation corpus digest (sorted SHA-256 digests of canonical example JSON, then SHA-256 of the canonical JSON array). Invoke `seal <proposal> <validation_digest>` before importing any validation examples. Each scope permits one sealed candidate and one validation corpus; new development observations and new proposals are frozen after sealing. Qualify, review the report (including the disabled-advisory comparator), explicitly activate using its digest and an approval-record digest. Use a fresh experiment scope and independently held corpus for another cycle; scope is not tenant authentication. Existing unsealed databases with disclosed validation cannot be retroactively sealed, and unsealed historical qualifications cannot authorize new activations or rollbacks; previously active versions remain replayable. This is commitment enforcement, not independent custody or a proof of genuine learning. Evaluate independent facts and compare the disabled baseline. Historical versions can be replayed.

The test suite demonstrates a synthetic learning lifecycle; it does not establish real-repository accuracy. The current vocabulary only describes direct literal returns in undecorated module-level Python functions; it does not resolve type shadowing, reachability, implicit returns, nested control flow, JS/TS, or framework contracts. No source execution or network calls.

Remaining: application scan integration, authenticated feedback and approvals, migrations and durable worker integration, genuine independent label custody, broader semantic vocabulary, multiple active rule sets, revocation, explicit disabled rollback, performance adaptation, CodeGraph comparison, frontend, complete production qualification. Keep this branch separate from main until those gates are reviewed.
