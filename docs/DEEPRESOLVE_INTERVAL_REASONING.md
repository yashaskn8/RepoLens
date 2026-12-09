# DeepResolve quadratic interval reasoning

Adds bounded nonlinear quadratic integer path constraints and interval-box
refinement as a separate candidate generator. All satisfying candidates
must still reproduce a failure in the existing primitive path interpreter.
The affine search and fixed samples remain available. A missing witness
never proves safety. No new dependency, model call, or repository-code
execution is introduced.

Limits: two integer inputs, degree-two expressions, bounded coefficients,
48 path states, 24 constraints, 768 interval boxes, and 24 candidate
inputs. Explicit Python assertions can now produce conditional
ASSERTION_FAILED witnesses under the assertions-enabled assumption.
Assertions are source-level specifications, not proof of business intent.
The original finding cause is not promoted.

Local isolated pytest suite: 208 passed (19 new cases). Independent integer
enumeration checks 300 interval enclosures and 200 small-domain quadratic
systems. Four authored nonlinear divisor probes miss with the previous
candidate channels and succeed with the added interval refinement. These
are controlled development checks, not held-out fault-localization scores.

Research basis: Cousot and Cousot, POPL 1977
(https://cs.nyu.edu/~pcousot/COUSOTpapers/POPL77.shtml); KLEE, OSDI 2008
(https://www.usenix.org/legacy/event/osdi08/tech/full_papers/cadar/cadar_html/paper.html);
Z3 arithmetic guide (https://microsoft.github.io/z3guide/docs/theories/Arithmetic/).
This is bounded interval constraint refinement, not a general SMT engine,
full abstract interpretation, dynamic incident reasoning, or frontier-model
parity. Z3 Python installation was unavailable in the local environment.
Production enablement and all existing qualification gates remain unchanged.
