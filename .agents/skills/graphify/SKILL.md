---
name: graphify
description: Navigate RepoLens with the official Graphify CLI and a local code-only graph. Use for scoped repository structure, symbol and dependency questions.
---

Read the project guidance in AGENTS.md and resume from DEVELOPMENT_STATE.md if present. Use the existing graph before searching repository source broadly.

Use the isolated Graphify CLI from the official graphifyy package. Set GRAPHIFY_BACKEND=none and GRAPHIFY_QUERY_LOG_DISABLE=1 for Graphify commands. Build or refresh with `graphify extract . --code-only`, which reuses the local manifest and cache. Follow .graphifyignore and keep generated graph output local.

Use a relevant symbol as the seed and a small budget, for example `graphify query "what calls production_isolation_blockers" --seed production_isolation_blockers --depth 2 --budget 450`. Use `graphify path` or `graphify explain` for focused relationships. Read the relevant code and tests to verify the graph's claims. Keep semantic extraction, models, external providers, cloud indexing and global graph updates disabled.
