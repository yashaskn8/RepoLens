# CodeGraph comparative design assessment — 2026-12-05

**Examined upstream:** colbymchenry/codegraph at `c97f6809628f5a51b3d21d944dd88887cfda8dfa` (package version 1.6.7, MIT license).

Sources:
- https://github.com/colbymchenry/codegraph/blob/c97f6809628f5a51b3d21d944dd88887cfda8dfa/LICENSE
- https://github.com/colbymchenry/codegraph/blob/main/site/src/content/docs/guides/indexing.md
- https://github.com/colbymchenry/codegraph/blob/main/site/src/content/docs/reference/api.md
- https://github.com/colbymchenry/codegraph/blob/main/src/db/schema.sql
- https://github.com/colbymchenry/codegraph/blob/main/README.md

## Comparison and decision

CodeGraph is a local tree-sitter-backed code-navigation graph with SQLite storage, incremental synchronization, symbol/reference relationships, caller/callee navigation and impact queries. Its documented library embedding requires a Node runtime with built-in SQLite; its CLI bundles a runtime. Its documentation describes file watching and explicit staleness reporting and also notes that some dynamic dispatch links are rebuilt across a project. The project exposes optional telemetry; if evaluated in a restricted environment it must be disabled and egress independently enforced.

RepoLens already has a Python tree-sitter ingestion pipeline, immutable Git snapshot manifests, graph artifacts, exact revision and tenant provenance, and bounded adaptive facts. CodeGraph's navigation edges are not equivalent to reviewed correctness facts or independently verified defects. A worktree watcher/index cannot replace RepoLens's immutable snapshot authority. A new runtime/package would require dependency qualification, license retention, isolated installation and provenance checks, and a demonstrated incremental benefit.

Decision: retain RepoLens's existing graph authority. Adopt design principles (content-addressed invalidation, explicit freshness, dependency-aware reanalysis and deterministic graph traversal), not an unqualified package. No upstream executable or installer was run; no upstream source was copied. This is a documented architecture/license assessment, not a measured performance or accuracy comparison.

## Required comparative experiment

Use the same authorized, frozen repositories and file inclusion rules. Pin both engine versions, enforce the same CPU/memory/time limits, disable telemetry, deny unapproved egress, and read only trusted fixture sources. Measure cold indexing, warm navigation, incremental update, resolved cross-file edge precision/recall, peak memory, latency and stale-edge handling. Check incremental-versus-full equivalence after edits, including unchanged callers of changed or newly resolved exports. Score graph edges independently from verified correctness defects. Compare RepoLens baseline and CodeGraph on the exact same disjoint cases; record unavailable measurements as unavailable. Do not adopt a dependency merely to report feature parity. Actual comparative measurements remain blocked on a qualified runner and independently reviewed fixture corpus.
