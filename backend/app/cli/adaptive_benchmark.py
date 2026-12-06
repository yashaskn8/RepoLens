"""Operator-selected immutable source sample: uncached versus warm cache.

Measures the advisory extraction lane only, never accuracy or whole-repository
coverage. The caller must supply an authorized local Git store and exact SHA.
No checkout, target execution, network acquisition or labels are used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import tempfile
import time

from app.adaptive.core import LocalKnowledge, MAX_SOURCE, REVISION, digest
from app.adaptive.repository import MAX_BYTES, MAX_FILES, analyze_manifest
from app.adaptive.semantic_cache import SemanticCache
from app.ingestion.git_inventory import GitInventory
from app.ingestion.schemas import AnalysisScope, FileEntry, RepositoryManifest


def compare_sample(workspace, revision, repository_url, paths, *, pairs=3):
    if (not REVISION.fullmatch(revision) or not 1 <= len(paths) <= MAX_FILES
            or len(set(paths)) != len(paths) or any(not p.endswith(".py") for p in paths)
            or type(pairs) is not int or not 1 <= pairs <= 5):
        raise ValueError("invalid benchmark sample")
    entries = []
    inventory = GitInventory(workspace, timeout=2.0)
    try:
        tree = inventory.root_tree(revision)
        total = 0
        for path in sorted(paths):
            item = inventory.path_entry(tree, path)
            if item is None or item.kind != "blob" or item.mode not in {"100644", "100755"}:
                raise ValueError("sample path is not an immutable regular file")
            raw = inventory.read_object(item.object_id, kind="blob", max_bytes=MAX_SOURCE)
            total += len(raw)
            if total > MAX_BYTES:
                raise ValueError("sample byte budget exceeded")
            entries.append(FileEntry(path=path, size_bytes=len(raw),
                                     content_sha256=hashlib.sha256(raw).hexdigest()))
    finally:
        inventory.close()
    manifest = RepositoryManifest(repository_url=repository_url, commit_hash=revision,
        files=entries, total_files=len(entries), total_size_bytes=total,
        analysis_scope=AnalysisScope(truncated=True, reason="explicit benchmark source sample"))
    cache = SemanticCache()
    with tempfile.TemporaryDirectory() as directory:
        db = LocalKnowledge(Path(directory) / "registry.db", digest("performance-measurement"))
        try:
            def run(use_cache):
                stats = {}
                started = time.monotonic()
                report = analyze_manifest(db, workspace, manifest, semantic_cache=cache if use_cache else None,
                                          cache_stats=stats)
                return report, {**stats, "seconds": time.monotonic() - started}
            reference, _ = run(True)
            if (reference["coverage"]["analyzed"] != len(entries)
                    or reference["coverage"]["unavailable"] or reference["coverage"]["stop_reason"]):
                raise ValueError("benchmark source sample was not fully analyzed")
            results = []
            for index in range(pairs):
                order = (False, True) if index % 2 == 0 else (True, False)
                measured = {}
                for use_cache in order:
                    report, stats = run(use_cache)
                    if report != reference:
                        raise ValueError("benchmark reports differ")
                    measured["warm" if use_cache else "uncached"] = stats
                if (measured["warm"]["hits"] != len(entries)
                        or measured["uncached"]["misses"] != len(entries)):
                    raise ValueError("benchmark cache accounting mismatch")
                results.append(measured)
            uncached = statistics.median(row["uncached"]["seconds"] for row in results)
            warm = statistics.median(row["warm"]["seconds"] for row in results)
            return {"classification": "PERFORMANCE_MEASUREMENT_ONLY", "repository": repository_url,
                    "revision": revision, "sample_paths": sorted(paths), "source_bytes": total,
                    "facts": len(reference["facts"]), "coverage": reference["coverage"],
                    "equivalent_reports": True, "learning_enabled": False,
                    "report_digest": reference["report_digest"], "pairs": results,
                    "uncached_median_seconds": uncached, "warm_median_seconds": warm}
        finally:
            db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--repository-url", required=True)
    parser.add_argument("--pairs", type=int, default=3)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    print(json.dumps(compare_sample(args.workspace, args.revision, args.repository_url,
                                    args.paths, pairs=args.pairs), sort_keys=True))


if __name__ == "__main__":
    main()
