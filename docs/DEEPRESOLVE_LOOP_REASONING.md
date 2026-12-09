# DeepResolve bounded loop reasoning

Adds bounded interpretation of primitive Python while loops and for loops
over known literal sequences or unshadowed integer range calls. Supports
nested loops, break, continue, loop else, and primitive numeric augmented
assignments. Records repeated statement visits and loop header locations.
Loop paths are conditional witnesses, not a diagnosis of the original
incident. Existing straight-line witness certificates remain supported.

Limits: 16 iterations per loop invocation and the existing 192 analysis
steps per input. Arbitrary iterators, dynamic calls, nonprimitive in-place
operations and unsupported syntax abstain. A missing witness is not a
proof of safety. Affine and quadratic candidate generation does not solve
loop invariants or unroll symbolic loop constraints; the concrete
interpreter checks candidates within its bounds.

Local isolated suite: 236 passed, 28 additional tests including independent
arithmetic oracles, loop termination and certificate integration. This is
development regression coverage, not independent real-world cause accuracy.
No new model or embedding calls, dependency changes, target-code execution,
or production-gate changes. General SMT, complete interprocedural reasoning
and held-out diagnosis accuracy remain outstanding.
