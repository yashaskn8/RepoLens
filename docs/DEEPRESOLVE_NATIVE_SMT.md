# Native SMT candidate integration

The existing bounded Python path interpreter now has an opt-in native Z3
backend on Linux x86_64 and ARM64 where the standard distribution libz3.so.4
is installed. Set REPOLENS_DEEPRESOLVE_SMT=1 in a development environment
to enable it. The existing affine, interval and fixed input candidates run
first. SMT handles supported integer expressions, including multiplication
and quotient/remainder with positive constant divisors. The translator is
limited to two integer parameters and supported straight-line branches
and assertions. It does not translate general Python, loops, or arbitrary
floating-point, object or cross-module state.

The fixed trusted worker uses Z3's documented C API in a separate process,
with a closed token grammar, bounded expression size, eight goals, a 75 ms
per-goal solver timeout, solver resource limits, 512 MiB memory limit,
two-second CPU and parent wall-clock limits. No target source is executed.
Missing, failed, unsatisfiable, or unknown results cannot prove safety.
All candidates must replay in the bounded primitive interpreter and remain
conditional witnesses; the original cause verdict is not promoted.

Local qualification with Debian libz3-4 4.13.3-1: 341 isolated tests passed,
including 17 new SMT cases. Four rare quotient/remainder fixtures improve
from 0/4 without the native solver to 4/4 with it. Dedicated CI provisions
the Ubuntu 24.04 libz3-4 4.8.12-3.1build1 package and requires native tests
rather than skipping missing solver coverage. Cross-version remote
qualification is not yet established. No Python dependency-lock change,
model, embedding or production-gate change.

Reference: https://z3prover.github.io/api/html/group__capi.html
The solver is real, but the program-to-constraint translation is limited.
General program semantics, independent frontier accuracy, production
isolation and deployment qualification remain outstanding.
