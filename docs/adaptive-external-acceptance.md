# Adaptive candidate: external acceptance handoff

## Engineering evidence

Exact-SHA remote-CI-qualified integration application revision: [`d9f09046395f112dea0a8c1432eac4727b77b7cf`](https://github.com/yashaskn8/RepoLens/commit/d9f09046395f112dea0a8c1432eac4727b77b7cf) (published on `origin/adaptive-deterministic-core` via authorized fast-forward push; ZERO Docker).

- [Adaptive core focused qualification 47679858552](https://github.com/yashaskn8/RepoLens/actions/runs/47679858552): Ubuntu (`113 passed in 8.03 s`; immutable 6-file source sample uncached/warm median `20.55 / 9.29 ms`, `-54.8%` warm latency) and Windows **PASSED**.
- [Adaptive native full qualification 47679858617](https://github.com/yashaskn8/RepoLens/actions/runs/47679858617): Ubuntu 24.04 backend **`3,057 passed, 19 skipped, 0 failed`** (`121.94 s`, resolving all Linux symlink and `SO_PEERCRED` skips); native **PostgreSQL 16.16 + pgvector + Redis 7.0.15** integration gate **`12 passed, 0 skipped`** (`3.30 s`); zero-key scripted agent gate **`32/32`** (`0` unsafe executions); Windows Path and Reparse-Point Security **PASSED**; Frontend **`270/270` unit tests + type-check + lint + reachability + production build PASSED**.
- Local intrinsic/ablation/performance evidence: 90/90 public ground-truth (`F1=1.00`, `0` FP), 35/35 full-analysis (`F1=1.00`, `0` FP), 15/15 defensive security blocked, 4-arm 5-repo whole-engine benchmark (`-91.9%` to `-96.7%` warm adaptive overhead, `+3` Git spawns, `663/0` warm cache hits), zero-Ollama LLM-independence ablation (`llm_independence_ablation.json`), and real-defect remediation + pytest + rollback (`test_product_quality_intelligence.py`).

These are engineering, performance, security, native-service, and developer-controlled evaluation measurements, not independently measured external generalization accuracy. No production eligibility or `main` promotion is asserted until external acceptance prerequisites are genuinely satisfied.

## Acceptance owners and necessary external inputs

| Gate | Responsible external party | Evidence required | Current status |
| --- | --- | --- | --- |
| Exact-candidate remote Linux CI | Authorized maintainer / release operator | Exact-SHA Linux + native PG 16.16/pgvector + Redis 7.0.15 + Windows + Frontend CI runs on `d9f09046` | **PASSED** (`47679858617`, `47679858552`) |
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
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" evaluate-final-holdout "$COMMITMENT" examples.json --engine-revision d9f09046395f112dea0a8c1432eac4727b77b7cf --snapshots snapshots.json
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" read-final-holdout "$COMMITMENT"
```

The evaluator accepts a caller-supplied engine revision and does not establish independent custody; external runtime attestation remains mandatory. Publish only authorized aggregate metrics: enabled/disabled precision, recall, F1 and confusion counts; coverage; missed expected positives; unreviewed advisories; case and family counts; runtime; commitment and result digest; externally attested engine revision; preregistered gate verdict. Do not publish per-case details to development. Missing independent evidence must remain NOT_MEASURED, not zero or 100%.

## Remediation feedback: independent review sequence

An authorized maintainer obtains the source-bound hypothesis through propose-manifest-repair, follows the canonical confirmed-finding, approved-plan and patch-verification process, and independently verifies actual behavior and intended contract. The validation role signs outcome_statement with the exact original observation and outcome evidence. The development role separately signs feedback_statement over the explicitly reviewed label and the outcome receipt digest. An open development experiment with the captured observation submits the combined record-review JSON envelope. Replay checks preserve both signatures. No successful patch automatically proves the label. Never reuse a final holdout observation as feedback.

To demonstrate learning rather than only intake, freeze a baseline, import independently reviewed outcomes into a new development experiment, qualify and explicitly approve a successor against fresh validation, and compare frozen versions on a separate independent final cohort. Report unfavorable results unchanged. Until external reviewers actually complete these steps, genuine self-improvement is unestablished.

## Release disposition

Engineering candidate qualified; external acceptance not complete. Leave the canonical authorization gates and benchmark ground truth unchanged. Preserve main until the responsible release authority explicitly approves promotion with the necessary evidence. This handoff changes documentation only.
