# DeepResolve cross-module navigation

The source-proof capture path now supports bounded cross-module backward
value-dependence navigation for a closed, straight-line Python subset.
Literal imports, aliases, ordinary package-relative imports with inert
initializers, and call-site contexts are supported. Source is obtained from
the same sealed scan index and checked against each projection digest. The
certificate records source digests and locations without storing raw source.

Bounds: eight files, 256 KiB aggregate source, 32 import path probes, 256
analysis steps, four call contexts, 64 sites. The resolver assumes the
repository root is on the module search path. External runtime imports,
dynamic dispatch, namespace packages, complex control flow, arbitrary alias
analysis and unsupported bindings are not proven. Missing or ambiguous
modules abstain. The certificate is navigation evidence only and does not
change the root-cause verdict.

102 isolated tests passed locally; full application and real-repository
qualification are separate. The prior symbol-location benchmark failed
5/8 against the unchanged 7/8 acceptance gate. An exact current-projection
symbol lookup was added in the preceding commit; its real-repository
improvement has not yet been established. Production remains gated.
