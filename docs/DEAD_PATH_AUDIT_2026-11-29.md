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


## Follow-up wiring and consolidation

- Active scan and PR entry routes now share the legacy input presentation rather than starting another stateful controller. Scan lifecycle status and recorded route-contract matches are reachable; unavailable graph nodes remain explicitly unavailable.
- Remediation compatibility exports are used by the active route. All five existing lifecycle panels were already reachable; patch labels now describe static verification without an assumed check count or safety guarantee.
- Existing read-only operator diagnostics are reachable through an independently server-authorized endpoint, with identity-keyed rendering and bounded requests. Mutation endpoints are not newly exposed.
- Exact reuse now delegates to the central authority digest; scanner, graph and specialist source coverage contributes to reuse invalidation. The existing agent execution topology and checkpoint contract are preserved because runtime specialist registration was confirmed and there was no demonstrated safe duplicate to remove.
- Legacy controllers remain preserved and test-covered. Their independent submission flows have not been mounted in production. Incremental reuse remains disabled pending verified full change discovery.
- Shared role, service status and footer components are mounted; common metric and progress styles are defined. This does not establish that every selector or export is reachable.
- New tests are committed. Latest combined CI and browser end-to-end behavior must be verified before marking this follow-up complete.


## Function-level follow-up

- Corrected the required empty-state description that caused the contract panel TypeScript build to fail.
- Reconnected the existing findings list, evidence renderer and severity toolbar on active routes. Additional evidence is available without starting additional remediation controllers. INFO is separately filterable.
- Bounded scan status, history, telemetry and complete findings-page retrieval. Rejected mismatched scan identity responses and backwards RUNNING-to-PENDING transitions. Shared poll reconciliation now also covers the preserved legacy workspace; late callbacks cannot release a newer submission lock.
- Existing owner checks, verification and mutation authorization remain unchanged. No claim is made that all legacy exports or backend functions are reachable.


## Runtime metadata and reuse follow-up

- Fixed the scan overview's legacy nested metadata assumption: the active backend emits architecture, languages and frameworks at the top level. Legacy nested fields are fallback only.
- Exact reuse now requires recorded completed workflow status, complete graph coverage, and identical complete scanner observations (not merely source-code authority or finding counts). Older or partial scans conservatively fall through to fresh analysis. The lookup is bounded to recent candidates; cache misses do not remove functionality.
- Scanner results are hashed without generated finding/evidence IDs. Missing or incomplete scanner observations cannot authorize reuse. The source's recorded architecture is preserved on eligible reuse. Incremental reuse is still not activated.
- Combined CI pending; no production release claim.

- CI fixture maintenance: the shared exact-SHA form now owns the labels under test, and the two remediation harnesses resolve the active compatibility export. Original request, race and account-isolation assertions remain enabled.


## Additional live-path restoration

- Reconnected the existing PR workflow status and audit trail within the authenticated detail telemetry tab. It uses the existing read-only event stream, not another submit controller; its report action opens the existing owned report.
- The existing change-summary panel now renders recorded counts and risk only when required evidence is available. Unknown risk is neutral rather than low-risk colored.
- The previously detached shared spinner now backs the common loading button and has real CSS independent of unavailable utility classes.
- No automated candidate deletion or activation of dormant mutation paths.


## Full-checkout inventory and candidate repair

The first generated report (CI run 46278135233) parsed 624 Python files, including all 397 backend application modules (102,172 lines; 3,500 definitions; zero parse failures and zero direct post-terminator statement candidates). It reported 247 conservative symbol candidates and one statically disconnected module (the legacy scan dispatcher). The frontend compiler examined 84 code files and 15,857 source lines: 70 unused-binding diagnostics, four disconnected modules, 138 cross-file export candidates and 40 CSS candidates. These are candidate counts, not dead-code counts.

All 70 reported frontend lexical diagnostics and one newly redundant import were addressed by removing unused bindings only; implementations were retained. The shared persisted PR publication evidence is now reachable and human confirmation is bound to its preview digest. The canonical symbol iterator is reused by agent tools without changing ordering. Report storage is typed against its existing protocol; quoted forward annotations are included in the audit. The legacy dispatcher remains deliberately excluded from production execution. Latest reports and full CI must establish the new baseline; no zero-dead-code claim.
