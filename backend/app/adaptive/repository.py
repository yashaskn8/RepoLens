"""Operator-local, bounded advisory analysis of an existing pinned manifest.

Use the production immutable Git object reader, never the worktree's bytes.
Do not publish findings, create reviewed labels, or modify the knowledge registry.
"""
import hashlib
import subprocess
import time

from app.adaptive.core import (MAX_FACTS, MAX_SOURCE, REVISION, VOCABULARY,
                               FLOW_VOCABULARIES, VOCABULARIES, SNAPSHOT_VOCABULARIES, ECMA_MODULE_VOCABULARIES,
                               digest, extract_facts, fact_payload, file_counter, source_suffixes)
from app.ingestion.git_inventory import GitInventory, InventoryBound
from app.ingestion.schemas import RepositoryManifest

MAX_FILES = 64
MAX_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_FILES = 4096
DEADLINE_SECONDS = 10.0

_TEST_DIRS = frozenset({
    "test", "tests", "testing", "integration", "integration_tests",
    "mock_tests", "proto_test", "e2e", "fixtures", "fixture", "__tests__",
})
_DOC_DIRS = frozenset({"docs", "doc", "examples", "example", "samples", "sample"})
_TOOL_DIRS = frozenset({"scripts", "script", "tools", "benchmarks", "benchmark", "profiling"})
_TOOL_FILES = frozenset({"setup.py", "noxfile.py", "fabfile.py"})


def _source_priority_tier(path: str) -> int:
    """Deterministic production-first tier used only when candidates exceed MAX_FILES."""
    parts = [part.lower() for part in path.split("/")]
    name = parts[-1]
    dirs = parts[:-1]
    if (any(d in _TEST_DIRS or d.startswith(("test_", "integration_")) or d.endswith(("_test", "_tests")) for d in dirs)
            or name.startswith("test_") or name.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
            or name == "conftest.py"):
        return 3
    if any(d in _DOC_DIRS for d in dirs):
        return 2
    if any(d in _TOOL_DIRS for d in dirs) or name in _TOOL_FILES:
        return 1
    return 0


def analyze_manifest(knowledge, repo_dir: str, manifest: RepositoryManifest, *, version=None, vocabulary=None,
                     deadline_seconds=DEADLINE_SECONDS, semantic_cache=None, cache_stats=None):
    """Analyze authorized snapshot facts under one frozen advisory version.

    Completeness is limited to admitted Python files, not semantic or repository
    completeness. A manifest is an input supplied by the trusted operator, not
    authentication or proof of repository ownership.
    """
    revision = manifest.commit_sha or manifest.commit_hash
    if not REVISION.fullmatch(revision) or manifest.commit_hash != revision:
        raise ValueError("manifest revision mismatch")
    if len(manifest.files) > MAX_MANIFEST_FILES:
        raise ValueError("manifest file budget exceeded")
    paths = [entry.path for entry in manifest.files]
    if len(set(paths)) != len(paths):
        raise ValueError("duplicate manifest paths")
    repository = digest(manifest.repository_url)
    pinned = knowledge.evaluate([], version)
    pinned_version = pinned["version"]
    active_vocabulary = knowledge.version_vocabulary(pinned_version)
    vocabulary = vocabulary or active_vocabulary or VOCABULARY
    if vocabulary not in VOCABULARIES:
        raise ValueError("unsupported fact vocabulary")
    if active_vocabulary is not None and active_vocabulary != vocabulary:
        raise ValueError("active rule vocabulary mismatch; use a disabled version for new vocabulary")
    facts = []
    module_sources = {}
    stats = cache_stats if cache_stats is not None else {"hits": 0, "misses": 0}
    stats.setdefault("hits", 0)
    stats.setdefault("misses", 0)

    def cached(inputs, compute):
        if semantic_cache is None:
            stats["misses"] += 1
            return compute()
        return semantic_cache.extract(owner=knowledge.owner, repository=repository,
            revision=revision, vocabulary=vocabulary, inputs=inputs,
            compute=compute, stats=stats)
    file_key = file_counter(vocabulary)
    coverage = {
        file_key: 0, "examined": 0, "analyzed": 0, "unavailable": 0,
        "source_bytes": 0, "stop_reason": None, "complete": False,
    }
    if vocabulary in FLOW_VOCABULARIES:
        coverage.update(unsupported_functions=0, unknown_facts=0)
    candidates = sorted((entry for entry in manifest.files
                         if entry.path.lower().endswith(source_suffixes(vocabulary))), key=lambda entry: entry.path)
    if len(candidates) > MAX_FILES:
        # Preserve exact lexicographic replay for <=MAX_FILES snapshots; when
        # bounded by MAX_FILES, prioritize production source ahead of tests/docs.
        candidates.sort(key=lambda entry: (_source_priority_tier(entry.path), entry.path))
    coverage[file_key] = len(candidates)
    if not 0 < deadline_seconds <= DEADLINE_SECONDS:
        raise ValueError("invalid analysis deadline")
    deadline = time.monotonic() + deadline_seconds
    inventory = GitInventory(repo_dir, timeout=min(2.0, deadline_seconds))
    try:
        tree = inventory.root_tree(revision)
        batch_paths = []
        for entry in candidates[:MAX_FILES]:
            if (entry.is_binary or entry.skipped_reason or not entry.content_sha256
                    or entry.size_bytes > MAX_SOURCE):
                continue
            try:
                GitInventory.validate_path(entry.path)
            except InventoryBound:
                continue
            batch_paths.append(entry.path)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            resolved_entries = {}
        else:
            inventory.timeout = min(2.0, remaining)
            resolved_entries = inventory.path_entries(tree, batch_paths)
        for entry in candidates:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                coverage["stop_reason"] = "time_limit"
                break
            if coverage["examined"] >= MAX_FILES:
                coverage["stop_reason"] = "file_limit"
                break
            coverage["examined"] += 1
            if (entry.is_binary or entry.skipped_reason or not entry.content_sha256
                    or entry.size_bytes > MAX_SOURCE):
                coverage["unavailable"] += 1
                continue
            if coverage["source_bytes"] + entry.size_bytes > MAX_BYTES:
                coverage["stop_reason"] = "byte_limit"
                break
            try:
                GitInventory.validate_path(entry.path)
                item = resolved_entries.get(entry.path)
                if item is None or item.kind != "blob" or item.mode not in {"100644", "100755"}:
                    raise ValueError("manifest path not a regular immutable blob")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    coverage["stop_reason"] = "time_limit"
                    break
                inventory.timeout = min(2.0, remaining)
                raw = inventory.read_object(item.object_id, kind="blob", max_bytes=entry.size_bytes)
                coverage["source_bytes"] += len(raw)
                if (len(raw) != entry.size_bytes
                        or hashlib.sha256(raw).hexdigest() != entry.content_sha256):
                    raise ValueError("manifest source mismatch")
                if vocabulary in SNAPSHOT_VOCABULARIES:
                    # Parse only after admission of the complete immutable
                    # snapshot, avoiding duplicate AST construction.
                    module_sources[entry.path] = (raw, digest(entry.path), entry.content_sha256)
                    continue
                def compute_file():
                    diagnostics = {}
                    extracted = extract_facts(raw, repository=repository, revision=revision,
                                              path_digest=digest(entry.path), expected_digest=entry.content_sha256,
                                              vocabulary=vocabulary, diagnostics=diagnostics)
                    return extracted, diagnostics
                extracted, diagnostics = cached(["file", digest(entry.path), entry.content_sha256], compute_file)
                if len(facts) + len(extracted) > MAX_FACTS:
                    coverage["stop_reason"] = "fact_limit"
                    break
                facts.extend(extracted)
                for key, value in diagnostics.items():
                    coverage[key] += value
                coverage["analyzed"] += 1
            except (InventoryBound, OSError, ValueError, SyntaxError, UnicodeError,
                    RecursionError, subprocess.TimeoutExpired):
                coverage["unavailable"] += 1
        else:
            coverage["complete"] = (
                manifest.analysis_scope is not None and not manifest.analysis_scope.truncated
                and not coverage["unavailable"]
            )
    except (InventoryBound, OSError, ValueError, subprocess.TimeoutExpired):
        coverage["stop_reason"] = "snapshot_unavailable"
    finally:
        inventory.close()
    if time.monotonic() >= deadline:
        coverage["complete"] = False
        coverage["stop_reason"] = coverage["stop_reason"] or "time_limit"
    if vocabulary in SNAPSHOT_VOCABULARIES and coverage["complete"]:
        if vocabulary in ECMA_MODULE_VOCABULARIES:
            from app.adaptive.ecma_modules import extract_ecma_module_facts as extract_module_facts
        else:
            from app.adaptive.module_analysis import extract_module_facts
        try:
            def compute_snapshot():
                diagnostics = {}
                result = extract_module_facts(module_sources, repository=repository, revision=revision,
                         all_paths=paths, diagnostics=diagnostics, deadline=deadline, vocabulary=vocabulary)
                return result, diagnostics
            inputs = ["snapshot", digest(sorted(paths)),
                      sorted((path, data[2]) for path, data in module_sources.items())]
            extracted, diagnostics = cached(inputs, compute_snapshot)
            if time.monotonic() >= deadline:
                raise TimeoutError("semantic deadline")
            facts = list(extracted)
            coverage.update(diagnostics)
            coverage["analyzed"] = len(module_sources)
        except (ValueError, SyntaxError, UnicodeError, RecursionError, TimeoutError):
            coverage["complete"] = False
            coverage["stop_reason"] = "semantic_limit"
    # No active version at start is a frozen disabled state, not a later lookup.
    result = pinned if pinned_version is None else knowledge.evaluate(facts, pinned_version)
    payload = {
        "repository": repository, "revision": revision,
        "version": pinned_version, "proposal": result.get("proposal"),
        "advisories": result["advisories"], "facts": [fact_payload(f) for f in facts],
        "coverage": coverage, "classification": "ADVISORY_ONLY",
        "policy": "manifest-advisory/1",
    }
    if vocabulary in FLOW_VOCABULARIES:
        payload["vocabulary"] = vocabulary
    return {**payload, "report_digest": digest(payload)}


def measure_manifest_reuse(knowledge, repo_dir, manifest, *, version=None, vocabulary=None):
    """Paired cold/warm measurement; never changes rules or benchmark labels."""
    from app.adaptive.semantic_cache import SemanticCache
    cache = SemanticCache()
    if knowledge.db.in_transaction:
        raise ValueError("measurement requires independent read snapshot")
    knowledge.db.execute("BEGIN")
    try:
        pinned = knowledge.evaluate([], version)["version"]
        runs = []
        reports = []
        for _ in range(2):
            stats = {"hits": 0, "misses": 0}
            started = time.monotonic()
            report = analyze_manifest(knowledge, repo_dir, manifest, version=pinned,
                vocabulary=vocabulary, semantic_cache=cache, cache_stats=stats)
            runs.append({**stats, "elapsed_seconds": time.monotonic() - started,
                         "coverage_complete": report["coverage"]["complete"]})
            reports.append(report)
        return {"classification": "PERFORMANCE_MEASUREMENT_ONLY",
                "equivalent_reports": reports[0] == reports[1],
                "cold": runs[0], "warm": runs[1],
                "version": pinned, "report_digest": reports[0]["report_digest"]}
    finally:
        knowledge.db.rollback()
