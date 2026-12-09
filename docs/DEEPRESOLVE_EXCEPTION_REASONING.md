# DeepResolve bounded exception reasoning

The primitive path interpreter now distinguishes escaping modeled faults
from faults handled by a statically resolved builtin exception type. It
preserves handler order, supported exception subclass relationships,
nested try/except, try/else and resulting variable-state dependencies.
Earlier handled faults are recorded with their source and handler lines
and structurally checked against the ordered witness trace.

Unsupported finalizers, exception binding names, unknown/shadowed exception
types and invalid control transfers abstain. This is not a full Python
exception engine. No target source is executed. Existing source attestation,
analysis budgets, conditional-witness separation and production gates remain
unchanged. Local isolated regression suite: 284 passed (28 new test cases).
This is not independent real-world diagnosis accuracy.

The preceding configuration-coverage commit passed its dedicated workflow
(263 tests) and returned static witnesses for 13/13 sampled findings, with
zero observed inference attempts. That corpus is not held-out fault
localization; its original selection and acceptance gates remain unchanged.
Main CI still failed in the human-approval transaction test. This change
does not claim to repair that unrelated transaction failure.
