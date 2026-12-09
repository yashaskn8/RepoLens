# DeepResolve affine constraint-guided candidate generation

Highest-priority reasoning increment: derive affine integer constraints from
bounded paths toward the finding anchor, then solve for candidate inputs.
One-dimensional conjunctions and two-dimensional conjunctions containing
an explicit nonconstant equality use exact integer arithmetic within the
supported bounds. Two-dimensional inequality-only paths use heuristic
vertex-neighbor candidates. Unsupported expressions overapproximate or
abstain; the result is never a proof of safety. Every candidate must replay
through the existing primitive-value interpreter before a conditional
witness is accepted. No model, target code execution, or dependency added.

Additional bounds: 48 traversed path states, 24 path constraints, 64 solve
calls and 32 additional candidate inputs, alongside the existing 128 sample
budget. Source and replay limits remain unchanged.

Local isolated suite: 189 passed (16 additional test cases). The arithmetic
oracle compares generated small-domain constraints with exhaustive integer
enumeration. Four deliberately constructed rare divisor cases improve from
0/4 using unchanged fixed samples to 4/4 using guided candidates. This is
a development regression result, not independent real-repository accuracy.
Two initial missed affine cases were corrected by generating candidates
near smaller-coordinate solutions and retaining concrete replay.

Research: DART (https://doi.org/10.1145/1064978.1065036), KLEE
(https://static.usenix.org/events/osdi08/tech/full_papers/cadar/cadar_html/paper.html),
Programming Z3 (https://theory.stanford.edu/~nikolaj/programmingz3.html).
This is a restricted standard-library affine solver, not an integrated SMT
engine, general symbolic execution, or general abstract interpretation.
The incident-causality and production gates are unchanged.
