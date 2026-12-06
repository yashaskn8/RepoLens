# Adaptive candidate: external acceptance handoff

## Engineering evidence

Qualified application revision: `0ee108fc28923242fef73d698990c5dfd4348145`. [Focused run](https://github.com/yashaskn8/RepoLens/actions/runs/47534677096), [native full run](https://github.com/yashaskn8/RepoLens/actions/runs/47534677101). Both focused matrices passed 107 tests. Backend: 3003 passed, 18 skipped, 171 warnings. Native integration: 11 passed. Scripted gate: 32 passed, zero failed. Frontend and Windows security passed. The six-file performance sample demonstrated exact report equivalence and median uncached/warm times of 25.54/19.93 ms over three pairs. These are regression and sample performance measurements, not independently measured accuracy. No production eligibility or main promotion is asserted.

## Acceptance owners and necessary external inputs

| Gate | Responsible external party | Evidence required | Current status |
| --- | --- | --- | --- |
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
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" evaluate-final-holdout "$COMMITMENT" examples.json --engine-revision 0ee108fc28923242fef73d698990c5dfd4348145 --snapshots snapshots.json
python -m app.cli.adaptive_learning --db "$REGISTRY" --scope "$OWNER" --experiment "$EXPERIMENT" read-final-holdout "$COMMITMENT"
```

The evaluator accepts a caller-supplied engine revision and does not establish independent custody; external runtime attestation remains mandatory. Publish only authorized aggregate metrics: enabled/disabled precision, recall, F1 and confusion counts; coverage; missed expected positives; unreviewed advisories; case and family counts; runtime; commitment and result digest; externally attested engine revision; preregistered gate verdict. Do not publish per-case details to development. Missing independent evidence must remain NOT_MEASURED, not zero or 100%.

## Remediation feedback: independent review sequence

An authorized maintainer obtains the source-bound hypothesis through propose-manifest-repair, follows the canonical confirmed-finding, approved-plan and patch-verification process, and independently verifies actual behavior and intended contract. The validation role signs outcome_statement with the exact original observation and outcome evidence. The development role separately signs feedback_statement over the explicitly reviewed label and the outcome receipt digest. An open development experiment with the captured observation submits the combined record-review JSON envelope. Replay checks preserve both signatures. No successful patch automatically proves the label. Never reuse a final holdout observation as feedback.

To demonstrate learning rather than only intake, freeze a baseline, import independently reviewed outcomes into a new development experiment, qualify and explicitly approve a successor against fresh validation, and compare frozen versions on a separate independent final cohort. Report unfavorable results unchanged. Until external reviewers actually complete these steps, genuine self-improvement is unestablished.

## Release disposition

Engineering candidate qualified; external acceptance not complete. Leave the canonical authorization gates and benchmark ground truth unchanged. Preserve main until the responsible release authority explicitly approves promotion with the necessary evidence. This handoff changes documentation only.
