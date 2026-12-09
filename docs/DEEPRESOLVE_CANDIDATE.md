# DeepResolve candidate (experimental, not enabled)

Purpose: deterministic evidence navigation for repository investigations, with no
LLM or embedding calls. This is a standalone candidate, not an active endpoint,
root-cause verifier, fix generator, or replacement for existing RepoLens gates.

## Research basis

- ARISE, May 2026: multi-granularity program graphs and dataflow-aware localization.
- SemNav, September 2026: deterministic candidate retrieval and semantic navigation.
- CuraLoc, October 2026: planned inspection of code.
- Better Call Grep, 2026: lexical retrieval as an evaluation baseline.
- Interprocedural slicing and graph-reachability dataflow analysis: established
  deterministic program-analysis foundations.

These are design inspirations, not evidence that the new search is superior to
the existing system. The candidate adapts graph navigation rather than adopting
the model-dependent parts of modern agentic systems.

## Candidate algorithm

Multi-source bounded best-first traversal over trusted snapshot-bound
adjacency projections, with stable tie-breaking, depth-sensitive state,
relationship scheduling costs, provenance trails, explicit limits, and
unsupported-link exclusion. A returned node is a retrieval candidate, never
a confirmed cause. Costs are hand-selected heuristics, not calibrated
confidence. The caller must provide authoritative, immutable and appropriately
directed links and authorize evidence IDs before constructing the projection.

No model runtime is imported. Unit tests cover ranking, stable ordering,
snapshot mismatch, unauthorized seeds, unsupported links, cycles, budgets and
a shallow alternative path. Local isolated unit tests passed (6 tests); full
repository qualification, integration, and comparative benchmarking are pending.

## Integration gates

1. Connect the server-owned graph and evidence registry, with no client-controlled
   graph or evidence identifiers.
2. Compare recall, precision, latency, and unsupported confirmation counts against
   the existing deterministic planner on frozen ground truth; keep unknowns.
3. Validate scope, authorization, budget exhaustion, and zero model calls end to
   end; retain existing patch verification, deployment restrictions and human
   approval.
4. Only after qualification, expose a separate read-only investigation feature.
   Root-cause assertions require an independent evidence verifier. Recommendations
   must distinguish static support from runtime behavior and maintainer intent.
