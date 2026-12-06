# Adaptive candidate: external acceptance handoff

## Engineering evidence

Locally qualified integration application revision: `8de2de5f2357a3ae77584d948c288abe5cab6af5` (merge `ec737227cc9a85823f7d2488204fd5917a3d7d7d` reconciling local `main` `42c67c3` and `adaptive-deterministic-core` `016ea4c`, plus Cycle 044 telemetry/capacity/4-arm benchmark and Cycle 045 batched `GitInventory.path_entries` + bounded production-first coverage + unseen-transfer/recovery assurance). Local Windows/SQLite qualification passed: focused adaptive/index/snapshot suite 207/207 + 6/6 integration assurance (129 adaptive tests total); full backend **3,027 passed, 42 skipped** (19 Windows symlinks, 11 PG/pgvector, 5 Linux `SO_PEERCRED`, 4 cloud keys, 2 provisioned public corpus, 1 Redis), **0 failed** (`599.12 s`); Alembic reversible migrations (`24b9e0a8c1d2`), reachability audits, offline release gate (1/1), Windows observability/cold-import (25/25), Windows reparse-point (2 passed, 2 skipped), scripted agent eval gate (32/32, 0 unsafe executions), ground-truth benchmark (90/90, F1=1.0), full-analysis system eval (35/35, TP=9/FP=0/FN=0, resolving all 3 prior misses), defensive security harness (15/15 blocked, 15/15 controls passed), and frontend reachability/type-check/lint/unit (269/269)/production build all passed. Five-repository, four-arm whole-engine benchmark completed 139/140 runs (90/90 candidate runs completed with 0 errors and 100% finding-digest invariance; 1 `original-main` cold run failed fail-closed during a host sleep pause), reducing active warm adaptive overhead by 91.9%–96.7% (`+159–293 ms` over disabled, `+3` Git spawns / `+1 ls-tree`, 663/0 warm cache hits) using explicitly labeled `SYNTHETIC_TEST_ONLY` ephemeral keys.

Exact-candidate remote Linux CI (with native PostgreSQL 16 + pgvector + Redis) is `BLOCKED` pending explicit release-owner push authorization per `docs/adaptive-ci-qualification-runbook.md`. Prior remote CI baseline on pre-merge adaptive revision `0ee108fc28923242fef73d698990c5dfd4348145`: [Focused run](https://github.com/yashaskn8/RepoLens/actions/runs/47534677096) (107/107 Linux & Windows), [native full run](https://github.com/yashaskn8/RepoLens/actions/runs/47534677101) (3003 passed, 18 skipped; 11 native integration passed; 32/32 scripted; frontend & Windows passed). These are regression, performance, and developer-controlled evaluation measurements, not independently measured external generalization accuracy. No production eligibility or main promotion is asserted.

## Acceptance owners and necessary external inputs

| Gate | Responsible external party | Evidence required | Current status |
| --- | --- | --- | --- |
| Exact-candidate remote Linux CI | Authorized maintainer / release operator | Push authorization for `8de2de5f2357a3ae77584d948c288abe5cab6af5` and green Linux + native PG/pgvector + Redis CI run | BLOCKED (push not authorized) |
| Real remediation feedback | Authorized maintainer and distinct verification/review roles | Original captured fact, exact immutable source and candidate digests, actual independent verification record, signed outcome and explicit development label | Not supplied |
| Adaptive generalization | Separate custodian with independent dataset control | Fresh repository-family-disjoint source snapshots and reviewed exact-fact labels; signed commitment before disclosure; attested frozen runtime | Not supplied |
| Canonical private final holdout | Authorized benchmark custodian and release operator | Governance-compliant sealed dataset, authenticated execution authority, transactional one-shot claim and independently attested runner | NOT_CONFIGURED |
| Production deployment | Authorized release operator | Deployment environment qualification, provisioned role/checkpoint separation, rollback and operational approval | Not supplied |

Do not place private fixtures, expected labels, private signing keys, registry databases or production credentials in this repository, development chat or development CI. The [canonical private holdout governance](PRIVATE_HOLDOUT_GOVERNANCE.md) explicitly prohibits pre-execution developer access. The adaptive final evaluator is separate and cannot authorize the canonical private benchmark.

## Adaptive evaluation: custodian-only sequence

The commands below are for the independent custodian's authorized environment, not the development agent. Use the exact qualified engine source and dependency lock, and attest the actual checkout and runtime outside the evaluator. Set REGISTRY, OWNER and EXPERIMENT to the independently controlled registry path and SHA-256 owner/experiment identities. Do not share keys. The owner needs distinct development, validation, approval and holdout keys and an already approved target version. Ensure each repository family is disjoint from development and earlier validation; exact digest disjointness alone cannot establish family separation.

1. Select fresh repositories and labels privately; include hard negatives, ambiguous cases and expected positives that the extractor might miss. Fix metric thresholds, coverage and unresolved-advisory handling before execution. Preserve the full manifest and evidence hashes.
2. Compute the exact corpus digest with LocalKnowledge.corpus_digest on the reviewed Example objects. Compute the snapshot digest using the CLI. Sign the canonical holdout_statement (owner, version, proposal, corpus, engine_revision, custody_evidence and snapshot_digest) with the separately enrolled custodian key. Keep private examples outside the development environment.
3. Commit the exact signed statement before exposing examples to the evaluation process. Execute once in the custodian's environment. Retain the result even if metrics or coverage are unacceptable. Do not retry after disclosure, including failed or interrupted attempts; externally claim the run before access. Use a fresh independently controlled corpus for later candidates.

```sh
# From backend/ on the qualified checkout; placeholders refer to custodian-owned inputs.
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" enroll-holdout-custodian "$CUSTODIAN_PUBLIC_KEY"
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" snapshot-holdout-digest snapshots.json
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" commit-final-holdout signed-commitment.json
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" evaluate-final-holdout "$COMMITMENT" examples.json --engine-revision 8de2de5f2357a3ae77584d948c288abe5cab6af5 --snapshots snapshots.json
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" read-final-holdout "$COMMITMENT"
```

The evaluator accepts a caller-supplied engine revision and does not establish independent custody; external runtime attestation remains mandatory. Publish only authorized aggregate metrics: enabled/disabled precision, recall, F1 and confusion counts; coverage; missed expected positives; unreviewed advisories; case and family counts; runtime; commitment and result digest; externally attested engine revision; preregistered gate verdict. Do not publish per-case details to development. Missing independent evidence must remain NOT_MEASURED, not zero or 100%.

## Remediation feedback: independent review sequence

An authorized maintainer obtains the source-bound hypothesis through propose-manifest-repair, follows the canonical confirmed-finding, approved-plan and patch-verification process, and independently verifies actual behavior and intended contract. The validation role signs outcome_statement with the exact original observation and outcome evidence. The development role separately signs feedback_statement over the explicitly reviewed label and the outcome receipt digest. An open development experiment with the captured observation submits the combined record-review JSON envelope. Replay checks preserve both signatures. No successful patch automatically proves the label. Never reuse a final holdout observation as feedback.

To demonstrate learning rather than only intake, freeze a baseline, import independently reviewed outcomes into a new development experiment, qualify and explicitly approve a successor against fresh validation, and compare frozen versions on a separate independent final cohort. Report unfavorable results unchanged. Until external reviewers actually complete these steps, genuine self-improvement is unestablished.

## Release disposition

Engineering candidate qualified; external acceptance not complete. Leave the canonical authorization gates and benchmark ground truth unchanged. Preserve main until the responsible release authority explicitly approves promotion with the necessary evidence. This handoff changes documentation only.
