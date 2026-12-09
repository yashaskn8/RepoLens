# DeepResolve bounded source replay and slicing

Development-only extension. At most 32 single-location Python findings per
scan may read a bounded passive Git blob from the original sealed index.
The blob must match the index digest, canonical evidence file hash and exact
anchor. Source is not retained in the new certificate. Existing finding
provenance, verdicts, and ground-truth data remain unchanged.

The source-only Python correctness detector can be replayed for five existing
rule IDs. This is a recorded repeat of the established detector on exact
source, not an independent algorithm or runtime proof. The read-only API
validates certificate identity and links it to the immutable finding and
evidence artifacts. Existing scans without a certificate abstain.

The backward value-dependence slice supports only closed, module-local,
straight-line Python functions with simple positional calls, assignments and
returns. It distinguishes call sites. Unsupported syntax, recursion, unknown
bindings and limits abstain. It is navigation only and assumes primitive
value operations; it is not general control-flow, cross-module, or alias
analysis. No target code or model is executed.

91 isolated tests passed locally. Source replay integration, real-repository
coverage and the full suite require the current CI results. The preview is
still disabled by default and blocked in production.
