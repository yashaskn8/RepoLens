# DeepResolve conditional path reasoning

The source certificate records a conditional failure at the exact attested
finding location. The bounded primitive-value interpreter analyzes Python AST
facts, follows branches and short-circuit evaluation on synthetic integer
inputs, and records assignment and branch dependencies. It never imports or
executes repository code and makes no model calls.

Six conditional failure families: zero divisors, out-of-range indexing,
None arithmetic, missing mapping keys, unbound locals, and None subscripting.
Inputs prioritize literal boundaries and neighbors. Limits: 64 KiB source,
3000 AST nodes, two positional parameters, 128 samples, 192 steps per sample,
bounded primitive values and containers. No proof of safety follows from
failure to find a witness. The engine cannot reason generally about dynamic
calls, loops, exceptions, concurrency, external state, or business intent.

A witness is displayed independently of the original cause verdict. It
does not promote UNKNOWN or prove that the condition occurred in an incident.
The certificate is part of the existing immutable finding artifact. It is
structurally validated on read; semantic interpretation takes place at scan time.

173 isolated tests passed locally, including 34 path tests and one additional
source-certificate integration test. These are development fixtures, not an
independent real-world accuracy estimate. Production remains gated.
Research: Cousot and Cousot, POPL 1977 (https://cs.nyu.edu/~pcousot/COUSOTpapers/POPL77.shtml);
KLEE, OSDI 2008 (https://static.usenix.org/events/osdi08/tech/full_papers/cadar/cadar_html/paper.html);
SWE-Bench Pro V2 (https://labs.scale.com/leaderboard/swe_bench_pro_public_v2).
The implemented interpreter uses bounded concrete samples, not a full
abstract interpreter or symbolic constraint solver.
