"""Operator-local, bounded advisory analysis of an existing pinned manifest.

Use the production immutable Git object reader, never the worktree's bytes.
Do not publish findings, create reviewed labels, or modify the knowledge registry.
"""
from dataclasses import asdict
import hashlib
import subprocess
import time

from app.adaptive.core import (MAX_FACTS, MAX_SOURCE, REVISION, VOCABULARY,
                               FLOW_VOCABULARIES, VOCABULARIES, digest, extract_facts)
from app.ingestion.git_inventory import GitInventory, InventoryBound
from app.ingestion.schemas import FileEntry, RepositoryManifest

MAX_FILES = 64
MAX_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_FILES = 4096
DEADLINE_SECONDS = 10.0


def _readable(entry: FileEntry) -> bool:
    return (not entry.is_binary and not entry.skipped_reason and bool(entry.content_sha256)
            and entry.size_bytes <= MAX_SOURCE)


def analyze_manifest(knowledge, repo_dir: str, manifest: RepositoryManifest, *, version=None, vocabulary=None):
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
    coverage = {
        "python_files": 0, "examined": 0, "analyzed": 0, "unavailable": 0,
        "source_bytes": 0, "stop_reason": None, "complete": False,
    }
    if vocabulary in FLOW_VOCABULARIES:
        coverage.update(unsupported_functions=0, unknown_facts=0)
    candidates = sorted((entry for entry in manifest.files
                         if entry.path.lower().endswith(".py")), key=lambda entry: entry.path)
    coverage["python_files"] = len(candidates)
    deadline = time.monotonic() + DEADLINE_SECONDS
    inventory = GitInventory(repo_dir, timeout=min(2.0, DEADLINE_SECONDS))
    try:
        tree = inventory.root_tree(revision)
        lookup_end = 0
        exact_paths = None
        for index, entry in enumerate(candidates):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                coverage["stop_reason"] = "time_limit"
                break
            if coverage["examined"] >= MAX_FILES:
                coverage["stop_reason"] = "file_limit"
                break
            coverage["examined"] += 1
            if not _readable(entry):
                coverage["unavailable"] += 1
                continue
            if coverage["source_bytes"] + entry.size_bytes > MAX_BYTES:
                coverage["stop_reason"] = "byte_limit"
                break
            try:
                inventory.timeout = min(2.0, remaining)
                if index >= lookup_end:
                    lookup_end = min(index + 3, MAX_FILES)
                    paths = tuple(candidate.path for candidate in candidates[index:lookup_end] if _readable(candidate))
                    try:
                        exact_paths = inventory.path_entries(tree, paths)
                    except (InventoryBound, OSError, ValueError, subprocess.TimeoutExpired):
                        # One unsupported path must not make its peers unavailable.
                        exact_paths = None
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        coverage["stop_reason"] = "time_limit"
                        break
                    inventory.timeout = min(2.0, remaining)
                item = (inventory.path_entry(tree, entry.path) if exact_paths is None
                        else exact_paths.get(entry.path))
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
                diagnostics = {}
                extracted = extract_facts(raw, repository=repository, revision=revision,
                                          path_digest=digest(entry.path), expected_digest=entry.content_sha256,
                                          vocabulary=vocabulary, diagnostics=diagnostics)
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
    # No active version at start is a frozen disabled state, not a later lookup.
    result = pinned if pinned_version is None else knowledge.evaluate(facts, pinned_version)
    payload = {
        "repository": repository, "revision": revision,
        "version": pinned_version, "proposal": result.get("proposal"),
        "advisories": result["advisories"], "facts": [asdict(f) for f in facts],
        "coverage": coverage, "classification": "ADVISORY_ONLY",
        "policy": "manifest-advisory/1",
    }
    if vocabulary in FLOW_VOCABULARIES:
        payload["vocabulary"] = vocabulary
    return {**payload, "report_digest": digest(payload)}
