# Dead-path and adversarial reachability audit — 2026-11-29

Method: three role-based review passes (frontend reachability, backend authority, regression/security). This is a static repository review with GitHub CI evidence, not a live penetration test or independent agent certification.

## Restored paths

- Scan details now reuse the existing scan overview, Markdown/JSON exports, telemetry and workflow timeline. The timeline consumes the already authorized event stream.
- Architecture documentation is accessible through a dedicated route; it is explicitly conceptual, not measured scan evidence.
- PR details now connect optional telemetry, complete Markdown reports, contract/dependency/config deltas and filtered impact provenance. Optional reads do not block required evidence or reuse stale account state.
- The previous diagnostics change broke eight existing recovery harness tests; the optional effect was moved outside the required recovery effect without removing or skipping tests.
- The existing incremental reuse helper is hardened against caller-provided tenant flags, unverified change scope, iterator exhaustion and reuse of modified evidence files. It is NOT enabled in the scan runtime until complete, authoritative change discovery and fresh verification integration exist.

## Preserved by design

- Production acquisition and scanner isolation gates are fail-closed. They are not dead code and are not bypassed.
- The legacy single-process recovery helper is not a second production scheduler. DurableWorkDispatcher owns the runtime.
- Operator-only mutation endpoints remain permission- and CSRF-gated; no public navigation was added to them.
- CLI, migrations, plugin hooks, tests and compatibility exports require reachability analysis that accounts for dynamic entry points.

## Verification status

The merged baseline passed CI. The subsequent diagnostics integration had frontend regression failures. Corrections and additional tests are committed, but the combined new revision must pass CI before claiming successful verification. The full repository has not yet been exhaustively analyzed.
