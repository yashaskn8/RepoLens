# Exact-candidate adaptive CI qualification runbook

Status: **PREPARED, NOT EXECUTED**. Pushing is a release action and is not
authorized by this document. Do not run the push command until the release
owner has authorized publishing the exact candidate revision.

## Purpose

Qualify one exact integration candidate on GitHub-hosted Linux and Windows
runners without promoting it to `main` and without deleting or rewriting the
existing adaptive branch.

The existing `adaptive-deterministic-core` branch is the candidate destination.
A fast-forward push of the integration candidate triggers the two adaptive
qualification workflows. The full required CI can then be dispatched against
the same committed SHA with the new `candidate_sha` input.

## Candidate identity

Set these values in the release shell; do not reuse a stale SHA:

```bash
CANDIDATE="$(git -C /path/to/repolens-integration rev-parse HEAD)"
ADAPTIVE_REMOTE_SHA="$(git ls-remote origin refs/heads/adaptive-deterministic-core | cut -f1)"
```

Required preflight, all of which must pass:

```bash
git -C /path/to/repolens-integration status --porcelain   # must be empty
git -C /path/to/repolens-integration merge-base --is-ancestor "$ADAPTIVE_REMOTE_SHA" "$CANDIDATE"
git -C /path/to/repolens-integration merge-base --is-ancestor origin/main "$CANDIDATE"
git -C /path/to/repolens-integration cat-file -e "$CANDIDATE^{commit}"
```

`origin/main` need not be an ancestor in the general case; for this
integration it is, because the candidate merges remote `main` `c135190` and the
adaptive branch. Record both parents in the release ticket.

Confirm that the candidate contains the expected merge commit and no conflict
markers:

```bash
git -C /path/to/repolens-integration log -1 --format='%H %P %s' "$CANDIDATE"
git -C /path/to/repolens-integration grep -n -E '^(<<<<<<<|=======|>>>>>>>)' -- . ':!*.lock'
```

## Push command (only after explicit authorization)

The push is a fast-forward of the current adaptive branch, so no force is
needed. A plain push is intentional: if the remote branch moved, the push is
rejected and the release must re-run the preflight.

```bash
git -C /path/to/repolens-integration push origin \
  "$CANDIDATE:refs/heads/adaptive-deterministic-core"
```

Then verify the remote ref and candidate identity:

```bash
test "$(git ls-remote origin refs/heads/adaptive-deterministic-core | cut -f1)" = "$CANDIDATE"
```

Do **not** force-push, delete the branch, push to `main`, or create a pull
request as part of this procedure.

## Workflows triggered by the push

A push to `adaptive-deterministic-core` triggers:

| Workflow | Coverage |
| --- | --- |
| `adaptive-core-qualification.yml` | Focused adaptive core tests on Ubuntu and Windows, lockfile check, compileall, adaptive CLI help, immutable-source performance sample on Linux |
| `adaptive-native-qualification.yml` | Full backend suite on Ubuntu 24.04 with native PostgreSQL 16 + pgvector + Redis, scripted agent gate, frontend type-check/lint/unit/build, Windows path-security job |

The workflows check out `github.sha` and each asserts `git rev-parse HEAD`
equals the expected revision before running. They require no repository
secrets; integration services are provisioned by the runner itself.

## Additional exact-SHA full CI dispatch

`ci.yml` now accepts an optional `candidate_sha` input for manual dispatch.
This does not change push or pull-request behavior. After the candidate is
published on the adaptive branch:

```bash
gh workflow run ci.yml \
  --repo yashaskn8/RepoLens \
  --ref adaptive-deterministic-core \
  -f candidate_sha="$CANDIDATE"
```

This runs the required full CI (Ubuntu backend with PostgreSQL/pgvector/Redis
service containers, frontend, Windows path security) against the exact
committed SHA, regardless of the branch head at dispatch time.

Optional native ARM64 jobs are gated by the existing dispatch inputs
`native_arm64_tests` and `native_isolation_feasibility`. Only request them if a
matching self-hosted ARM64 runner is online; otherwise record them as
`NOT_RUN`.

## Expected evidence

Accept only runs whose checkout step reports `$CANDIDATE` and whose
`Verify exact revision` step passed.

| Artifact | Workflow |
| --- | --- |
| `backend-reachability` | `ci.yml`, `adaptive-native-qualification.yml` |
| `frontend-reachability` | `ci.yml`, `adaptive-native-qualification.yml` |
| `repolens-agent-eval-scripted` | `ci.yml`, `adaptive-native-qualification.yml` |
| JUnit `ci-pytest.xml` / `ci-integration.xml` (uploaded by CI) | `ci.yml` |

Record the run IDs, conclusion, exact SHA, runner OS, Python/Node versions,
passed/skipped/failed counts and artifact digests in the release ledger.

## Abort and recovery

- If preflight fails or the remote branch moved, stop. Do not force-push.
- If a workflow fails, keep the branch and candidate intact; open a fix commit
  and repeat the full preflight on the new SHA.
- Reverting the adaptive branch to an earlier commit is a destructive ref
  change and requires separate authorization. Prefer a forward revert commit.
- `main` must remain untouched until the release gate in
  `docs/adaptive-external-acceptance.md` is satisfied.

## Current blockers

| Gate | Status |
| --- | --- |
| Explicit push authorization | NOT GRANTED |
| Exact-candidate remote CI | NOT RUN |
| Release-owner promotion approval | NOT GRANTED |
