# DeepResolve hybrid metadata retrieval candidate

The existing preview now has a separate ranked retrieval result using three
channels: BM25 over canonical graph node labels, file paths and route metadata;
normalized label or exact route metadata matching; and the existing bounded
graph traversal after edge-trail replay. Reciprocal rank fusion (k=60) combines
their rankings. All candidates carry a canonical graph artifact node locator.
The original graph trails and root-cause rule remain unchanged.

Bounds: 20,000 documents, 1,024 characters per tokenized field, 128 tokens per
document, 64 query terms, 64 ranked candidates per channel and 20 fused results.
No new dependencies, model calls, embeddings or target-repository execution.
The query is derived from attested finding locations; arbitrary text questions,
full-source BM25, context-sensitive dependence slicing, broader cause rules,
real-repository benchmarks and full application zero-model instrumentation
remain outside this change.

Local isolated suite: 54 passed with pytest importlib mode. Three authored
synthetic retrieval cases compare graph-only navigation (1/3 target hits) with
hybrid navigation (3/3); this is not evidence of general superiority or a
production accuracy estimate. A network/process guard test and a disconnected
candidate abstention test protect the retrieval/verification boundary.
Application CI and production qualification remain separate gates. The preview
is still disabled by default and blocked in production.
