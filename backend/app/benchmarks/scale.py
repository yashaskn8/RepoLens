"""Deterministic large-repository benchmark harness; no repository code executes."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
import tracemalloc
from typing import Iterable

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from app.analysis.diff_engine import ChangeDiffEngine
from app.analysis.impact_frontier import advance_frontier
from app.graph.persistent import PersistentRepositoryGraph
from app.indexing.facts import search_postings, select_candidates
from app.indexing.persistent import IndexLimits, PersistentIndex
from app.ingestion.change_objects import changed_objects, changed_workspaces
from app.ingestion.git_inventory import GitInventory


PRESETS = {"1k": 1_000, "10k": 10_000, "100k": 100_000}


def ai_work_envelope(candidate_ids: Iterable[str], *, repository_files: int = 1) -> dict:
    """Exercise canonical admission; inventory size may not affect its AI budget."""
    from app.llm.admission import AdmissionDecision, build_admission_plan
    unique = sorted(set(candidate_ids))[:64]
    state = {"source_evidence_available": True, "manifest_summary": {"total_files": repository_files},
             "deterministic_correctness_candidates": [{"candidate_id": value} for value in unique]}
    plan = build_admission_plan(state, "bug")
    admitted = min(3, len(unique))
    calls = int(plan.decision == AdmissionDecision.CLOUD_REQUIRED and admitted > 0)
    return {"unresolved_candidates": len(unique), "admitted_candidates": admitted,
            "decision": plan.decision.value, "planned_call_upper_bound": calls,
            "planned_output_token_upper_bound": plan.max_output_tokens,
            "planned_context_token_upper_bound": admitted * 1_200 if calls else 0}


def assert_inventory_independent_ai_work(repository_a_files: int, repository_b_files: int,
                                         candidate_ids: Iterable[str]) -> dict:
    if repository_a_files <= 0 or repository_b_files <= repository_a_files:
        raise ValueError("repository B must be larger than repository A")
    first = ai_work_envelope(candidate_ids, repository_files=repository_a_files)
    second = ai_work_envelope(candidate_ids, repository_files=repository_b_files)
    if first != second:
        raise AssertionError("AI work scaled with unrelated inventory")
    return {"repository_a_files": repository_a_files, "repository_b_files": repository_b_files,
            "same_candidate_set": True, "envelope": first}


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *args], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    return result.stdout.strip()


def _write_fast_import(repo: Path, message: str, entries: Iterable[tuple[str, bytes]], *, parent: str | None = None) -> None:
    process = subprocess.Popen(["git", "-C", str(repo), "fast-import", "--quiet"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert process.stdin is not None
    header = [b"commit refs/heads/main\n", b"author RepoLens Benchmark <benchmark@invalid> 0 +0000\n",
              b"committer RepoLens Benchmark <benchmark@invalid> 0 +0000\n"]
    encoded_message = message.encode()
    header.append(f"data {len(encoded_message)}\n".encode() + encoded_message + b"\n")
    if parent:
        header.append(f"from {parent}\n".encode())
    for item in header:
        process.stdin.write(item)
    for path, content in entries:
        process.stdin.write(f"M 100644 inline {path}\ndata {len(content)}\n".encode())
        process.stdin.write(content)
        process.stdin.write(b"\n")
    process.stdin.write(b"done\n")
    process.stdin.close()
    error = process.stderr.read() if process.stderr else b""
    if process.wait(timeout=300) != 0:
        raise RuntimeError("git fast-import failed: " + error.decode(errors="replace")[:1000])


def generate_passive_repository(repo: Path, file_count: int, *, symbols_per_file: int = 1,
                                vendor_ratio: float = 0.0, fanout: int = 0,
                                scc_size: int = 0, workspace_depth: int = 0) -> tuple[str, str, dict]:
    """Create controlled Git objects directly; no generated source is imported or run."""
    if file_count <= 0 or file_count > 2_000_000:
        raise ValueError("file_count must be between 1 and 2,000,000")
    if symbols_per_file <= 0 or symbols_per_file > 32:
        raise ValueError("symbols_per_file must be between 1 and 32")
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--quiet", str(repo)], check=True, timeout=30)
    generated_files = max(0, file_count - 2)
    fanout_files = min(max(0, fanout), generated_files)
    cycle_files = min(max(0, scc_size), generated_files)
    stress_files = max(fanout_files, cycle_files)
    vendor_files = min(int(file_count * min(max(vendor_ratio, 0.0), 0.9)),
                       max(0, generated_files - stress_files))

    def source_path(index: int) -> str:
        return f"src/p{index // 1000 + 1:04d}/module_{index:07d}.py"

    def entries():
        yield "src/p0000/hot.py", b"import time\nasync def unresolved_candidate(value):\n    time.sleep(1)\n    return value\n"
        yield "src/core.py", b"def shared(value):\n    return value\n"
        for index in range(generated_files):
            vendor = stress_files <= index < stress_files + vendor_files
            path = (f"vendor/p{index // 1000 + 1:04d}/module_{index:07d}.py"
                    if vendor else source_path(index))
            imports = "from src.core import shared\n" if index < fanout_files else ""
            if index < cycle_files:
                target = (index + 1) % cycle_files
                target_path = source_path(target).removesuffix(".py").replace("/", ".")
                imports += f"from {target_path} import duplicate\n"
            body = imports + "\n".join(
                f"def {'duplicate' if symbol == 0 else f'symbol_{symbol}'}(value):\n    return value"
                for symbol in range(symbols_per_file)) + "\n"
            yield path, body.encode()
        if workspace_depth:
            root = ""
            patterns = []
            for depth in range(min(workspace_depth, 16)):
                root = f"{root}packages/level{depth}/"
                patterns.append(root.rstrip("/"))
                yield root + "package.json", json.dumps({"name": f"@bench/level{depth}",
                    "exports": {".": "./index.ts"}}).encode()
                yield root + "index.ts", f"export const level = {depth};\n".encode()
            yield "package.json", json.dumps({"private": True, "workspaces": patterns}).encode()

    _write_fast_import(repo, "base", entries())
    base = _git(repo, "rev-parse", "refs/heads/main")
    changed = b"def shared(value):\n    return value + 1\n"
    _write_fast_import(repo, "tiny change", [("src/core.py", changed)], parent=base)
    workspace_files = 2 * min(workspace_depth, 16) + (1 if workspace_depth else 0)
    shape = {"represented_files": file_count + workspace_files,
             "requested_source_files": file_count, "vendor_files": vendor_files,
             "generated_files": 0, "fanout_files": fanout_files, "cycle_files": cycle_files,
             "workspace_files": workspace_files}
    return base, _git(repo, "rev-parse", "refs/heads/main"), shape


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * percentile))]


@contextmanager
def _clock(metrics: dict, key: str):
    started = time.perf_counter()
    yield
    metrics[key] = round(time.perf_counter() - started, 6)


def _sqlite_disk_usage(database: Path) -> dict[str, int]:
    """Measure SQLite main DB plus WAL and SHM auxiliary files truthfully."""
    main_bytes = database.stat().st_size if database.exists() else 0
    wal_path = Path(str(database) + "-wal")
    shm_path = Path(str(database) + "-shm")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    shm_bytes = shm_path.stat().st_size if shm_path.exists() else 0
    return {
        "database_main_bytes": main_bytes,
        "database_wal_bytes": wal_bytes,
        "database_shm_bytes": shm_bytes,
        "database_total_disk_bytes": main_bytes + wal_bytes + shm_bytes,
    }


def _process_peak_rss_bytes() -> int:
    import sys
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _PMC()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        hproc = kernel32.GetCurrentProcess()
        fn = getattr(kernel32, "K32GetProcessMemoryInfo", None) or ctypes.windll.psapi.GetProcessMemoryInfo
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
        fn.restype = wintypes.BOOL
        if fn(hproc, ctypes.byref(counters), counters.cb):
            return int(counters.PeakWorkingSetSize)
        return 0
    try:
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(rss * (1 if sys.platform == "darwin" else 1024))
    except Exception:
        return 0


def run_scale_benchmark(*, file_count: int, symbols_per_file: int = 1,
                        vendor_ratio: float = 0.0, fanout: int = 0,
                        scc_size: int = 0, workspace_depth: int = 0,
                        max_index_seconds: float = 900,
                        keep_directory: str | None = None) -> dict:
    """Run local deterministic paths and report live-model work as not executed."""
    holder = tempfile.TemporaryDirectory(prefix="repolens-scale-") if keep_directory is None else None
    root = Path(holder.name if holder else keep_directory).resolve()
    root.mkdir(parents=True, exist_ok=True)
    repo, database = root / "fixture.git", root / "benchmark.db"
    metrics: dict = {"schema_version": 2, "requested_files": file_count,
        "profile": {"symbols_per_file": symbols_per_file, "vendor_ratio": vendor_ratio,
                    "fanout": fanout, "scc_size": scc_size, "workspace_depth": workspace_depth,
                    "max_index_seconds": max_index_seconds}}
    process_cpu_started = time.process_time()
    total_started = time.perf_counter()
    tracemalloc.start()
    try:
        with _clock(metrics, "fixture_generation_seconds"):
            base, head, shape = generate_passive_repository(repo, file_count, symbols_per_file=symbols_per_file,
                vendor_ratio=vendor_ratio, fanout=fanout, scc_size=scc_size, workspace_depth=workspace_depth)
        metrics["inventory"] = shape
        inventory = GitInventory(str(repo))
        try:
            with _clock(metrics, "discovery_seconds"):
                changes, discovery = changed_objects(inventory, inventory, base, head,
                    max_files=512, max_entries=max(20_000, min(file_count + 1024, 250_000)), seconds=120)
        finally:
            inventory.close()
        metrics["discovery"] = {**discovery, "materialized_change_records": len(changes)}
        engine = create_engine("sqlite:///" + database.as_posix())
        sql_stats = {"statements": 0, "completed_statements": 0, "execution_seconds": 0.0}

        @event.listens_for(engine, "before_cursor_execute")
        def before_statement(conn, cursor, statement, parameters, context, executemany):
            sql_stats["statements"] += 1
            context._repolens_benchmark_started = time.perf_counter()

        @event.listens_for(engine, "after_cursor_execute")
        def after_statement(conn, cursor, statement, parameters, context, executemany):
            sql_stats["completed_statements"] += 1
            sql_stats["execution_seconds"] += time.perf_counter() - context._repolens_benchmark_started

        from app.models import Base
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        limits = IndexLimits(max_files=file_count + workspace_depth * 2 + 32,
            max_source_bytes=max(52_428_800, file_count * symbols_per_file * 256),
            max_seconds=max_index_seconds, manifest_files=min(file_count + 32, 2048),
            max_database_bytes=max(2_147_483_648, file_count * symbols_per_file * 32_768))
        cold = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                               repo_dir=str(repo), commit_sha=base, limits=limits)
        with _clock(metrics, "cold_index_seconds"):
            cold.build_manifest()
        metrics["cold_index"] = {**dict(cold.stats), **_sqlite_disk_usage(database)}
        unchanged = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                                    repo_dir=str(repo), commit_sha=base, limits=limits)
        with _clock(metrics, "unchanged_warm_index_seconds"):
            unchanged.build_manifest()
        metrics["unchanged_warm_index"] = dict(unchanged.stats)
        # Backward-compatible keys now truthfully mean an unchanged warm pass.
        metrics["warm_index_seconds"] = metrics["unchanged_warm_index_seconds"]
        metrics["warm_index"] = dict(unchanged.stats)
        before_size = _sqlite_disk_usage(database)["database_total_disk_bytes"]
        interrupted = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                                      repo_dir=str(repo), commit_sha=head,
                                      limits=replace(limits, max_files=1))
        with _clock(metrics, "interruption_seconds"):
            interrupted.build_manifest()
        if interrupted.stats["inventory_complete"]:
            raise AssertionError("bounded interruption did not produce a partial generation")
        resumed = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                                  repo_dir=str(repo), commit_sha=head, limits=limits)
        with _clock(metrics, "resume_time_seconds"):
            resumed.build_manifest()
        if not resumed.stats["inventory_complete"]:
            raise AssertionError("resumed generation did not complete")
        metrics["tiny_change_index_seconds"] = round(
            metrics["interruption_seconds"] + metrics["resume_time_seconds"], 6)
        metrics["tiny_change_index"] = dict(resumed.stats)
        metrics["recovery"] = {
            "status": "EXECUTED",
            "interrupted_complete": interrupted.stats["inventory_complete"],
            "interrupted_stop_reason": interrupted.stats["stop_reason"],
            "resume_complete": resumed.stats["inventory_complete"],
            "resume_reused_files": resumed.stats["reused_files"],
            "false_complete": bool(interrupted.stats["inventory_complete"]),
        }
        reopened = PersistentIndex(session, tenant_id="benchmark", repository_url="benchmark://fixture",
                                   repo_dir=str(repo), commit_sha=head, limits=limits)
        with _clock(metrics, "snapshot_reopen_seconds"):
            reopened.open_snapshot(resumed.snapshot_id)
        metrics["resume_status"] = "EXECUTED"
        metrics["persistent_storage_growth_bytes"] = max(
            0, _sqlite_disk_usage(database)["database_total_disk_bytes"] - before_size
        )
        metrics["final_storage_disk"] = _sqlite_disk_usage(database)
        warm = resumed
        latencies = []
        for query in ("unresolved candidate", "shared value", "duplicate") * 7:
            started = time.perf_counter()
            search_postings(warm, query, limit=8, examined_limit=128)
            latencies.append((time.perf_counter() - started) * 1000)
        metrics["retrieval_ms"] = {"p50": round(statistics.median(latencies), 4),
                                   "p95": round(_percentile(latencies, 0.95), 4), "samples": len(latencies)}
        with changed_workspaces(str(repo), str(repo), base, head, max_files=512,
                                max_file_bytes=1_048_576, max_bytes=8_388_608) as (left, right, coverage):
            diff = ChangeDiffEngine().compute_structural_diff(left, right, base, head, "benchmark://fixture")
            diff.discovery_coverage = coverage
        graph = PersistentRepositoryGraph(warm)
        stress_probe_count = min(64, max(shape["fanout_files"], shape["cycle_files"]))
        fanout_observed = 0
        cycle_observed = 0
        for index in range(stress_probe_count):
            source_path = f"src/p{index // 1000 + 1:04d}/module_{index:07d}.py"
            edges = graph._cross_edges(source_path)
            if index < shape["fanout_files"] and any(edge.target == "file:src/core.py" for edge in edges):
                fanout_observed += 1
            if index < shape["cycle_files"]:
                target = (index + 1) % shape["cycle_files"]
                target_path = f"file:src/p{target // 1000 + 1:04d}/module_{target:07d}.py"
                if any(edge.target == target_path for edge in edges):
                    cycle_observed += 1
        expected_fanout_sample = min(shape["fanout_files"], stress_probe_count)
        expected_cycle_sample = min(shape["cycle_files"], stress_probe_count)
        stress_verified = (fanout_observed == expected_fanout_sample
                           and cycle_observed == expected_cycle_sample)
        metrics["stress_graph"] = {
            "files_examined": stress_probe_count,
            "expected_fanout_edges_in_sample": expected_fanout_sample,
            "observed_fanout_edges": fanout_observed,
            "expected_cycle_edges_in_sample": expected_cycle_sample,
            "observed_cycle_edges": cycle_observed,
            "verified": stress_verified,
        }
        if not stress_verified:
            raise AssertionError("generated stress graph did not produce its source-attested edges")
        frontier = None
        with _clock(metrics, "impact_frontier_seconds"):
            for _ in range(16):
                frontier = advance_frontier(graph, diff, frontier)
                if not frontier["queue"] or frontier["stopped"]:
                    break
        metrics["graph"] = {"edges_loaded": len(frontier["edges"]), "nodes_loaded": len(frontier["nodes"]),
                            "frontier_pages": frontier["pages"], "frontier_remaining": len(frontier["queue"]),
                            "partial": frontier["partial"]}
        bug = select_candidates(warm, "bug")
        bug_coverage = dict(warm.query_coverage)
        security = select_candidates(warm, "security")
        security_coverage = dict(warm.query_coverage)
        ids = [candidate.candidate_id for candidate in bug + security]
        metrics["candidate_counts"] = {"scope": "BOUNDED_SELECTED", "bug": len(bug),
            "security": len(security), "unique": len(set(ids)),
            "bug_coverage": bug_coverage, "security_coverage": security_coverage}
        admission = ai_work_envelope(ids)
        metrics["model_admission"] = {"status": "EVALUATED", **admission}
        metrics["model_execution"] = {"status": "NOT_EXECUTED", "calls": None, "tokens": None}
        metrics["verifier_execution"] = {"status": "NOT_EXECUTED", "attempts": None}
        metrics["ai"] = {"status": "NOT_EXECUTED", "model_calls": None, "tokens": None,
                         "verifier_attempts": None, **admission}
        metrics["scale_invariant"] = assert_inventory_independent_ai_work(100_000, max(100_001, file_count * 2), ids)
        _, peak = tracemalloc.get_traced_memory()
        metrics["peak_python_allocation_bytes"] = peak
        metrics["peak_rss_bytes"] = _process_peak_rss_bytes()
        metrics["resource_profile"] = {
            "scope": "passive benchmark process only; subprocess CPU/RSS and SQL fetch time excluded",
            "process_cpu_seconds": time.process_time() - process_cpu_started,
            "wall_seconds": time.perf_counter() - total_started,
            "sql": dict(sql_stats),
        }
        warm.close()
        reopened.close()
        session.close()
        engine.dispose()
        return metrics
    finally:
        tracemalloc.stop()
        if holder is not None:
            holder.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="RepoLens passive extreme-scale benchmark")
    parser.add_argument("--preset", choices=sorted(PRESETS))
    parser.add_argument("--files", type=int)
    parser.add_argument("--symbols-per-file", type=int, default=1)
    parser.add_argument("--vendor-ratio", type=float, default=0.0)
    parser.add_argument("--fanout", type=int, default=0)
    parser.add_argument("--scc-size", type=int, default=0)
    parser.add_argument("--workspace-depth", type=int, default=0)
    parser.add_argument("--max-index-seconds", type=float, default=900)
    parser.add_argument("--keep-directory")
    parser.add_argument("--output")
    args = parser.parse_args()
    count = args.files or PRESETS.get(args.preset or "1k", 1_000)
    result = run_scale_benchmark(file_count=count, symbols_per_file=args.symbols_per_file,
        vendor_ratio=args.vendor_ratio, fanout=args.fanout, scc_size=args.scc_size,
        workspace_depth=args.workspace_depth, max_index_seconds=args.max_index_seconds,
        keep_directory=args.keep_directory)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
