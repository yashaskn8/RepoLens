# SARIF branch consolidation

This integration reconciles the alternative SARIF drafts into one implementation. The verified exporter in PR #5 is canonical; PR #7 and PR #9 contributed stable snippet-derived namespaced fingerprints, a response byte cap, compatibility URL, deterministic ordering, scope metadata, maintenance policy and cadence. The two export URLs use the same tenant-authorized handler; only the report action renders a download control. Older draft-specific exporter APIs, overlapping UI and duplicate scheduled workflows are superseded, not shipped in parallel.

The original feature research documents and commit histories are retained. Focused regression tests cover path/identifier redaction, quoted assignments, fingerprint stability, endpoint compatibility and response bounds. The combined cadence runs focused backend and frontend checks and creates deduplicated planning/regression issues only. No deployment or production-readiness gate is waived.

Full combined CI and independent security review are still required before release.
