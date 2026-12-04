# Model-independent benchmark handoff

This is a procedure, not a new benchmark result. Do not use coverage observations as accuracy labels.

## Before the Codex live benchmark

- Use the exact promoted Git revision. Record `git rev-parse HEAD` and `git status --porcelain`; identify any dirty changes, including dependency updates, before comparing scores.
- From backend, check `uv lock --check` and install the locked environment with `uv sync --locked --extra dev --extra observability`.
- Record the SHA-256 of backend/uv.lock, Python version, OS, target repository revision, scanner versions and availability, execution mode, resource bounds, and whether caches are cold or warm. Never record credentials or private source in shared reports.
- Set AI_EXECUTION_MODE=DETERMINISTIC, LOCAL_LLM_ENABLED=false and LOCAL_EMBEDDING_ENABLED=false. Do not set provider credentials for this measurement.
- Keep OpsBlaze and all benchmark labels, split membership, thresholds, and scoring logic unchanged.

## Separate measurements

1. Existing deterministic ground-truth suite: use the canonical runner and report its declared scope, dataset hash, eligible/executed case counts, and raw confusion counts. This is not a full authenticated scan measurement.
2. Actual application execution: use the existing authenticated scan path with a pinned source snapshot. Record completion, scanner/index/graph/retrieval coverage, abstentions, time, and inference-entrypoint attempts. Source coverage checks are not labeled accuracy benchmarks.
3. Final independent accuracy evaluation: Codex owns this execution. Keep evaluation inputs separated from labels; report TP, FP, FN, precision, recall, F1, unconfirmed/unsupported results, timeouts, skipped files, and hard safety violations. Do not replace missing measurements with zero or report an incomplete run as a pass.

Report cold and warm runs separately. Compare like-for-like resource bounds and tool availability. If a scan is incomplete, report the reason instead of silently excluding it. Preserve independent verification and human review for remediation. Do not execute target repository scripts or tests.

No final live benchmark is run by this qualification change.
