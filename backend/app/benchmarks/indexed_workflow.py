"""Measure indexed workflow initialization before its first graph node."""

import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.agents import graph
from app.analysis.store import EvidenceStore
from app.benchmarks.scale import generate_passive_repository
from app.context.runtime import ScanIntelligenceRuntime
from app.indexing.persistent import IndexLimits, PersistentIndex
from app.models import Base

BUILDERS = ("build_bug_candidates", "build_security_flow_candidates", "build_architecture_candidates")
CANDIDATE_GROUPS = ("correctness", "security_flow", "architecture")
WARMUPS = 2
TRIALS = 7


def _digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


async def _measure(files: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="repolens-indexed-init-") as temporary:
        repo = Path(temporary) / "fixture.git"
        base, _, shape = generate_passive_repository(repo, files, symbols_per_file=2, fanout=4, scc_size=3)
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        queries = 0

        @event.listens_for(engine, "before_cursor_execute")
        def count_queries(*_args):
            nonlocal queries
            queries += 1

        index = None
        try:
            with Session(engine) as session:
                index = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                                        repo_dir=str(repo), commit_sha=base, limits=IndexLimits(max_files=files + 32))
                manifest = index.build_manifest()
                assert index.stats["inventory_complete"], index.stats
                store = EvidenceStore(manifest)
                store.persistent_index = index
                timings, statements, builder_counts, candidate_digests = [], [], [], []
                for trial in range(WARMUPS + TRIALS):
                    runtime = await ScanIntelligenceRuntime.build(store, repo_dir=str(repo))
                    compiled = SimpleNamespace(ainvoke=AsyncMock(side_effect=lambda payload, **kwargs: payload))
                    with patch.object(graph, "build_analysis_graph", return_value=compiled), patch.multiple(
                        graph, **{name: Mock(wraps=getattr(graph, name))
                                  for name in BUILDERS}
                    ):
                        queries = 0
                        started = perf_counter()
                        result = await graph.run_analysis_workflow(
                            store, "00000000-0000-0000-0000-000000000001", str(repo),
                            tenant_id="benchmark", context_engine=runtime.context_engine,
                            repository_graph=runtime.repository_graph,
                        )
                        elapsed = (perf_counter() - started) * 1000
                        compiled.ainvoke.assert_awaited_once()
                        if trial < WARMUPS:
                            continue
                        timings.append(elapsed)
                        statements.append(queries)
                        builder_counts.append({name: getattr(graph, name).call_count for name in BUILDERS})
                        candidate_digests.append(_digest({
                            group: result[f"deterministic_{group}_candidates"] for group in CANDIDATE_GROUPS
                        }))
                assert len(set(candidate_digests)) == 1
                return {
                    "fixture_commit": base, "fixture_shape": shape, "sql_statements": statements,
                    "redundant_builder_calls": builder_counts, "candidate_inventory_sha256": candidate_digests[0],
                    "latency_ms": timings, "latency_median_ms": statistics.median(timings),
                    "latency_range_ms": [min(timings), max(timings)],
                }
        finally:
            if index is not None:
                index.inventory.close()
            engine.dispose()


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    output = parser.parse_args().output
    random.seed(7)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    diff = subprocess.check_output(["git", "diff", "--binary", "HEAD"])
    report = {
        "scope": "synthetic indexed workflow initialization with graph execution stubbed at entry",
        "warmups": WARMUPS, "trials_per_workload": TRIALS, "concurrency": 1, "random_seed": 7,
        "cache": "reused built SQLite snapshot; fresh graph facade per trial",
        "model": None, "database": "SQLAlchemy sqlite:// in-memory", "os": platform.platform(),
        "python": sys.version, "cpu": platform.processor(), "logical_processors": os.cpu_count(),
        "packages": {name: importlib.metadata.version(name) for name in ("sqlalchemy", "langgraph", "pydantic")},
        "git_head": revision, "tracked_diff_sha256": hashlib.sha256(diff).hexdigest(), "workloads": {},
    }
    started = perf_counter()
    for count in (24, 96, 192):
        report["workloads"][str(count)] = await _measure(count)
    report["duration_seconds"] = perf_counter() - started
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
