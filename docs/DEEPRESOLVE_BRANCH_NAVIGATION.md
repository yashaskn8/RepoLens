# Cross-module branch-aware navigation

The existing closed-world Python slice now explores both syntactic branches
with separate environments, including early returns, conditions containing
calls, and nested anchors. It preserves context-specific definition sites and
control dependencies. A global budget of 32 branch states supplements the
existing source, call-depth, operation and evidence limits. An unsupported
or unbound branch fails closed. This is a conservative branch union for the
admitted subset, not a path feasibility or runtime causality proof; the
certificate and API limitations state that explicitly.

348 isolated tests passed locally with native Z3 required, including seven
new branch/certificate tests. General cross-module loops, exception flow,
aliasing, arbitrary object semantics and cross-module SMT translation remain
outside this extension. No model calls or production-gate changes.
