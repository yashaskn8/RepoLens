# DeepResolve bounded finalizer reasoning

Within the primitive Python interpreter, finally suites now execute after
normal completion, handled or escaping modeled exceptions, returns, and
loop control. A cleanup fault can replace a pending fault; a cleanup return
or loop signal can suppress it. Analysis limitations remain uncatchable.
Ordered trace positions distinguish an original fault from later cleanup
and delayed handler visits. Recorded certificates retain source attestation
and the conditional-witness versus incident-cause distinction.

The local isolated suite passed 296 tests, including 12 new finalizer
regressions. Source and test blobs must match those local versions before
main is updated. This is limited primitive interpretation, not general
resource ownership, arbitrary exception semantics, or complete program
analysis. No LLM dependency, model calls, execution of target code, or
production-gate changes. Remote application qualification is separate.
