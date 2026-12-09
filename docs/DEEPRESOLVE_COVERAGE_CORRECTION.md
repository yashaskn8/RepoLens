# DeepResolve public-corpus coverage correction

The actual previous qualification artifact (run 48313883545, artifact
16290232379) contains 23 Humanize findings: one Python rounding witness
and 22 mutable action reference observations. Weaviate has one Python
async blocking observation. Of 13 sampled investigations only one static
witness was reproduced. This drove the implementation, not a new synthetic
benchmark threshold.

A separate bounded YAML syntax-node checker now independently verifies a
literal unpinned external action reference at the attested job or step
location. It rejects ambiguous syntax and does not evaluate expressions,
invoke constructors, fetch or run actions. It uses PyYAML already present
in the repository lock. It proves a recorded configuration property only.
Existing Python detector replay may admit up to 16,000 AST nodes without
raising the 3,000-node navigation or 64 KiB source limits.

256 local isolated tests passed; 20 additional tests beyond the loop
increment. The larger-AST admission unit test mocks the detector, so the
actual scanner replay and scan integration require remote qualification.
Real-corpus coverage improvement has not yet been measured. No benchmark
labels or selection, release gates, dependencies or model calls changed.
