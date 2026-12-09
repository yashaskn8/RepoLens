# DeepResolve development preview

This is an opt-in, development-only read-only investigation. Enable backend
DEEPRESOLVE_PREVIEW_ENABLED=true and build/start the frontend with
NEXT_PUBLIC_DEEPRESOLVE_PREVIEW_ENABLED=true only in a trusted development
environment. Production rejects the preview regardless of the flag.

The Resolve Issue link opens a separate page for a confirmed finding.
The backend uses existing authorization and immutable scan artifacts. It does
not reacquire repositories, execute repository source, use embeddings, call
an LLM, or generate/apply a patch. It refuses missing, released, stale, or
inconsistent artifact evidence. The search engine returns related locations,
not proofs of runtime causality. Only the recorded positive HTTP method
mismatch has a cause rule in this preview; other detectors return UNKNOWN.
Current contract detector identity and paired evidence are supported.
Exact-reuse scans with incompatible provenance and large graph artifacts may
be unsupported. No arbitrary question-understanding capability is claimed.

The isolated search, projection, and authority tests ran locally (27 passed).
Application-level API, frontend, comparative accuracy and real-repository
qualification remain required; the preview must not be promoted to production
on the strength of isolated tests. Existing remediation and release gates
remain authoritative.
