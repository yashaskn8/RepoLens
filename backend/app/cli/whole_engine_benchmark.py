"""Whole-engine benchmark for the authenticated deterministic scan pipeline.

The harness runs the real in-process scan worker against local, pinned public
Git snapshots. Repository acquisition is replaced by a byte-preserving local
copy so the measurement excludes network variability while retaining the
production analysis, scanner, verifier and reporting path. Repository source
is never executed. Model providers, scanner binaries, Docker and paid APIs are
not used.

Each cold run is a fresh OS process. A warm run repeats the scan in the same
process after one prime scan; this is a process-warm and exact-reuse
observation, not a claim about a persistent external cache.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Sequence
from unittest.mock import MagicMock, patch

SCHEMA = "repolens-whole-engine-benchmark/1"

DEFAULT_CASES: tuple[tuple[str, str, str], ...] = (
    ("humanize", "python-humanize/humanize", "2ddb5903cdc1c7e6eb6b083f4f99f73db50aecd9"),
    ("weaviate", "weaviate/weaviate-python-client", "3e548f8f9936fb907566f6e7e7eede40c5274b8b"),
)

COVERAGE_KEYS = (
    "scanner_coverage",
    "candidate_selection_coverage",
    "ai_admission",
    "graph_coverage",
    "retrieval_coverage",
    "index_coverage",
    "analysis_scope",
    "ai_cloud_budget",
    "verification_summary",
    "workflow_completion_status",
)

OBSERVED_METHODS = (
    ("app.llm.router", "LLMRouter", "generate", True),
    ("app.llm.gateway", "CapabilityAIGateway", "generate", True),
    ("app.embeddings.service", "LocalEmbeddingService", "_ensure_loaded", False),
    ("app.embeddings.adapter", "LocalEmbeddingAdapter", "embed", True),
    ("app.indexing.embeddings", "NvidiaEmbeddingAdapter", "embed", True),
    ("app.indexing.embeddings", "HuggingFaceEmbeddingAdapter", "embed", True),
    ("app.indexing.embeddings", "CohereEmbeddingAdapter", "embed", True),
)


def _sha256_json(value: Any) -> str:
    serialized = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_LFS_SKIP_SMUDGE": "1",
    })
    return env


def _git(*args: str, cwd: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(cwd), *args],
        env=_git_env(), text=True, timeout=60,
    ).strip()


def _percentile(values: Sequence[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, int(round(quantile * len(ordered) + 0.499999)))
    return ordered[min(rank, len(ordered)) - 1]


def _memory_snapshot() -> tuple[int, int]:
    """Return (current, peak) working-set bytes for this process."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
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

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        process = kernel32.GetCurrentProcess()
        function = getattr(psapi, "GetProcessMemoryInfo", None)
        if function is None:
            function = getattr(kernel32, "K32GetProcessMemoryInfo", None)
        if function is not None:
            function.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD,
            ]
            function.restype = wintypes.BOOL
            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            if function(process, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)
        return 0, 0
    import resource

    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
    return peak, peak


def _configure_worker_environment(args: argparse.Namespace, runtime_root: Path) -> None:
    database = (runtime_root / "application.sqlite3").as_posix()
    os.environ.update({
        "TESTING": "true",
        "ENVIRONMENT": "development",
        "DATABASE_URL": f"sqlite:///{database}",
        "CHECKPOINT_DATABASE_URL": "",
        "AI_EXECUTION_MODE": "DETERMINISTIC",
        "LOCAL_LLM_ENABLED": "false",
        "LOCAL_EMBEDDING_ENABLED": "false",
        "SEMGREP_ENABLED": "false",
        "TRIVY_ENABLED": "false",
        "OSV_SCANNER_ENABLED": "false",
        "GITHUB_DELIVERY_ENABLED": "false",
        "GITHUB_PR_REVIEW_WRITE_ENABLED": "false",
        "AGENT_INVESTIGATOR_ENABLED": "true",
        "ADAPTIVE_REGISTRY_DIRECTORY": str(args.registry or ""),
        "ADAPTIVE_CHECKPOINT_DIRECTORY": str(args.checkpoint or ""),
        "ADAPTIVE_SEMANTIC_CACHE_ENABLED": "true" if args.cache else "false",
    })


def _observe_inference_entrypoints() -> tuple[Counter, list[str]]:
    attempts: Counter = Counter()
    errors: list[str] = []
    for module_name, class_name, method_name, asynchronous in OBSERVED_METHODS:
        key = f"{class_name}.{method_name}"
        try:
            cls = getattr(importlib.import_module(module_name), class_name)
            original = getattr(cls, method_name)
        except (AttributeError, ImportError) as exc:
            errors.append(f"{key}: {type(exc).__name__}")
            continue
        if asynchronous:
            @wraps(original)
            async def wrapped(*args, __key=key, __original=original, **kwargs):
                attempts[__key] += 1
                return await __original(*args, **kwargs)
        else:
            @wraps(original)
            def wrapped(*args, __key=key, __original=original, **kwargs):
                attempts[__key] += 1
                return __original(*args, **kwargs)
        setattr(cls, method_name, wrapped)
    return attempts, errors


def _adaptive_summary(metadata: dict[str, Any]) -> dict[str, Any] | None:
    value = metadata.get("adaptive_analysis")
    if not isinstance(value, dict):
        return None
    summary = {
        key: value.get(key)
        for key in ("policy", "classification", "status", "reason", "owner")
        if key in value
    }
    report = value.get("report")
    if isinstance(report, dict):
        summary["report_version"] = report.get("version")
        hypotheses = report.get("hypotheses")
        summary["hypothesis_count"] = len(hypotheses) if isinstance(hypotheses, list) else None
        summary["report_digest"] = _sha256_json(report)
    portfolio = value.get("portfolio")
    if isinstance(portfolio, dict):
        summary["portfolio_digest"] = _sha256_json(portfolio)
    return summary


def _finding_rows(findings: Sequence[Any]) -> list[dict[str, Any]]:
    rows = []
    for finding in findings:
        evidence_rows = sorted(
            (
                {
                    "path": evidence.file_path,
                    "start": evidence.start_line,
                    "end": evidence.end_line,
                }
                for evidence in finding.evidences
            ),
            key=lambda item: (item["path"], item["start"] or 0, item["end"] or 0),
        )
        rows.append({
            "rule_id": finding.rule_id,
            "category": finding.category,
            "detector": finding.detector_id,
            "verdict": finding.verification_verdict,
            "evidence": evidence_rows,
        })
    return sorted(rows, key=lambda item: (
        item["rule_id"] or "", item["verdict"] or "",
        json.dumps(item["evidence"], sort_keys=True),
    ))


def _run_single_scan(
    *,
    client: Any,
    execute_background_scan: Any,
    SessionLocal: Any,
    ScanModel: Any,
    FindingModel: Any,
    scans_module: Any,
    source: Path,
    repository: str,
    revision: str,
    acquisition: str,
    mode: str,
    scan_index: int,
    attempts: Counter,
    observer_errors: list[str],
    workspace: Path,
    arm: str,
) -> dict[str, Any]:
    repo_url = f"https://github.com/{repository}.git"
    workspaces: list[Path] = []
    checkpoint_root = Path(tempfile.mkdtemp(prefix="repolens-bench-checkpoint-"))
    checkpoint_db = checkpoint_root / "checkpoint.sqlite3"

    def acquire(repo_url, branch=None, **kwargs):
        if repo_url != f"https://github.com/{repository}.git":
            raise ValueError("unexpected repository requested")
        destination = Path(tempfile.mkdtemp(prefix="repolens-bench-scan-"))
        workspaces.append(destination)
        if acquisition == "clone":
            subprocess.run(
                ["git", "-c", "core.autocrlf=false", "clone", "--no-local",
                 "--no-checkout", "--", str(source), str(destination)],
                env=_git_env(), check=True, capture_output=True, timeout=120,
            )
        else:
            shutil.copytree(source, destination, dirs_exist_ok=True)
        subprocess.run(
            ["git", "-C", str(destination), "-c", "core.autocrlf=false",
             "checkout", "--detach", revision],
            env=_git_env(), check=True, capture_output=True, timeout=120,
        )
        if _git("rev-parse", "HEAD", cwd=destination) != revision:
            raise ValueError("local corpus revision changed")
        return str(destination), revision

    attempts_before = sum(attempts.values())
    api_started = time.perf_counter()
    try:
        with patch.object(scans_module, "clone_repository", side_effect=acquire):
            created = client.post("/api/v1/scans", json={"repository_url": repo_url})
            if created.status_code != 202:
                raise RuntimeError(
                    f"scan submission failed: {created.status_code} {created.text[:300]}"
                )
            scan_id = created.json()["id"]
            cpu_started = time.process_time()
            scan_started = time.perf_counter()
            asyncio.run(execute_background_scan(
                scan_id=scan_id,
                repo_url=repo_url,
                branch=None,
                checkpoint_db_path=str(checkpoint_db),
            ))
            elapsed_ms = (time.perf_counter() - scan_started) * 1000.0
            cpu_ms = (time.process_time() - cpu_started) * 1000.0
            end_to_end_ms = (time.perf_counter() - api_started) * 1000.0

        db = SessionLocal()
        try:
            scan = db.get(ScanModel, scan_id)
            if scan is None:
                raise RuntimeError("scan row disappeared")
            metadata = dict(scan.model_metadata or {})
            findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
            rows = _finding_rows(findings)
            verdicts = Counter(row["verdict"] or "UNKNOWN" for row in rows)
            current_rss, peak_rss = _memory_snapshot()
            record = {
                "schema": SCHEMA,
                "arm": arm,
                "case": source.name,
                "repository": repository,
                "expected_revision": revision,
                "actual_revision": scan.commit_hash,
                "scan_id": scan_id,
                "scan_index": scan_index,
                "mode": mode,
                "status": scan.status,
                "workflow_completion_status": metadata.get("workflow_completion_status"),
                "elapsed_ms": round(elapsed_ms, 3),
                "end_to_end_ms": round(end_to_end_ms, 3),
                "cpu_ms": round(cpu_ms, 3),
                "rss_bytes": current_rss,
                "peak_rss_bytes": peak_rss,
                "findings_count": len(rows),
                "findings_digest": _sha256_json(rows),
                "findings": rows,
                "verdict_counts": dict(sorted(verdicts.items())),
                "abstentions": verdicts.get("POSSIBLE", 0),
                "coverage": {key: metadata.get(key) for key in COVERAGE_KEYS},
                "adaptive_analysis": _adaptive_summary(metadata),
                "inference_attempts": sum(attempts.values()) - attempts_before,
                "observer_errors": observer_errors,
                "cloud_calls": (metadata.get("ai_cloud_budget") or {}).get("used_cloud_calls"),
                "error": metadata.get("error"),
                "application_revision": _git("rev-parse", "HEAD", cwd=workspace),
                "application_dirty": bool(_git("status", "--porcelain", cwd=workspace)),
                "dependency_lock_sha256": _sha256_file(workspace / "uv.lock")
                if (workspace / "uv.lock").is_file() else None,
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "executable": sys.executable,
            }
        finally:
            db.close()
        return record
    finally:
        for destination in workspaces:
            shutil.rmtree(destination, ignore_errors=True)
        shutil.rmtree(checkpoint_root, ignore_errors=True)


def run_worker(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    corpus_root = Path(args.corpus_root).resolve()
    source = corpus_root / args.case
    report_path = Path(args.report).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    runtime_root = Path(tempfile.mkdtemp(prefix="repolens-bench-runtime-"))
    _configure_worker_environment(args, runtime_root)

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "arm": args.arm,
        "case": args.case,
        "repository": args.repository,
        "revision": args.revision,
        "workspace": str(workspace),
        "runs": [],
        "observer_errors": [],
        "status": "FAILED",
    }
    try:
        if not source.is_dir():
            raise ValueError(f"corpus snapshot not found: {source}")
        if _git("rev-parse", "HEAD", cwd=source) != args.revision:
            raise ValueError("corpus snapshot revision does not match the pin")
        if _git("rev-parse", "HEAD", cwd=workspace) is None:
            raise ValueError("application workspace is not a Git checkout")
        sys.path.insert(0, str(workspace))

        from fastapi.testclient import TestClient
        import app.models  # noqa: F401  Register SQLAlchemy models.
        from app.api.routes import scans as scans_module
        from app.api.routes.scans import execute_background_scan
        from app.cli.create_operator import create_or_elevate_operator
        from app.core.database import Base, get_db
        from app.main import app
        from app.models.finding import FindingModel
        from app.models.scan import ScanModel
        from app.services.auth_service import AuthService
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool

        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=engine)
        SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        db = SessionLocal()
        try:
            user = create_or_elevate_operator(
                db,
                email="whole_engine_benchmark@example.invalid",
                password="WholeEngineBenchmark12345!",
            )
            auth = AuthService(db)
            raw_session, raw_csrf, _ = auth.create_session(user)
        finally:
            db.close()

        def override_get_db():
            session = SessionLocal()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db
        attempts, observer_errors = _observe_inference_entrypoints()
        report["observer_errors"] = observer_errors
        with TestClient(app) as client:
            client.cookies.set("repolens_session", raw_session)
            client.cookies.set("repolens_csrf", raw_csrf)
            client.headers["X-CSRF-Token"] = raw_csrf
            with patch.object(scans_module, "SessionLocal", SessionLocal), \
                 patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan",
                       return_value=MagicMock()):
                for index in range(args.runs):
                    mode = "prime" if args.runs > 1 and index == 0 else (
                        "warm" if args.runs > 1 else "cold"
                    )
                    record = _run_single_scan(
                        client=client,
                        execute_background_scan=execute_background_scan,
                        SessionLocal=SessionLocal,
                        ScanModel=ScanModel,
                        FindingModel=FindingModel,
                        scans_module=scans_module,
                        source=source,
                        repository=args.repository,
                        revision=args.revision,
                        acquisition=args.acquisition,
                        mode=mode,
                        scan_index=index,
                        attempts=attempts,
                        observer_errors=observer_errors,
                        workspace=workspace,
                        arm=args.arm,
                    )
                    report["runs"].append(record)
        report["status"] = "COMPLETED" if all(
            run["status"] == "COMPLETED" for run in report["runs"]
        ) else "FAILED"
    except Exception as exc:  # noqa: BLE001 - report, do not hide worker failure
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        shutil.rmtree(runtime_root, ignore_errors=True)
        report_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    return 0 if report["status"] == "COMPLETED" else 1


def _cases_from_args(args: argparse.Namespace) -> list[tuple[str, str, str]]:
    if not args.cases:
        return list(DEFAULT_CASES)
    requested = {item.strip() for item in args.cases.split(",") if item.strip()}
    selected = [case for case in DEFAULT_CASES if case[0] in requested]
    unknown = requested - {case[0] for case in selected}
    if unknown:
        raise ValueError(f"unknown benchmark case(s): {', '.join(sorted(unknown))}")
    return selected


def _workspace_python(workspace: Path, explicit: str | None) -> Path | None:
    if explicit:
        candidate = Path(explicit)
        return candidate if candidate.is_file() else None
    for relative in ("Scripts/python.exe", "bin/python", "bin/python3"):
        candidate = workspace / ".venv" / relative
        if candidate.is_file():
            return candidate
    return None


def _prepare_arm(
    name: str,
    workspace: Path | None,
    python: Path | None,
    registry: str = "",
    checkpoint: str = "",
    cache: bool = False,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "arm": name,
        "workspace": str(workspace) if workspace else None,
        "python": str(python) if python else None,
        "registry": str(registry or ""),
        "checkpoint": str(checkpoint or ""),
        "semantic_cache": cache,
    }
    if workspace is None or not workspace.is_dir():
        record.update(status="NOT_MEASURED", reason="application workspace not supplied")
        return record
    if python is None or not python.is_file():
        record.update(status="NOT_MEASURED", reason="worker Python environment not available")
        return record
    try:
        record["application_revision"] = _git("rev-parse", "HEAD", cwd=workspace)
        record["application_dirty"] = bool(_git("status", "--porcelain", cwd=workspace))
        record["dependency_lock_sha256"] = _sha256_file(workspace / "uv.lock")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        record.update(status="NOT_MEASURED", reason=f"invalid workspace: {type(exc).__name__}")
        return record
    if record["application_dirty"]:
        record.update(
            status="NOT_MEASURED",
            reason="workspace has uncommitted changes; exact-revision measurement refused",
        )
        return record
    record["status"] = "MEASURED"
    return record


def _invoke_worker(
    *,
    script: Path,
    arm: dict[str, Any],
    case: tuple[str, str, str],
    output_dir: Path,
    runs: int,
    acquisition: str,
    timeout_seconds: int,
    label: str,
) -> dict[str, Any]:
    name, repository, revision = case
    run_path = output_dir / "runs" / f"{arm['arm']}-{name}-{label}.json"
    log_path = output_dir / "logs" / f"{arm['arm']}-{name}-{label}.log"
    command = [
        arm["python"], str(script), "worker",
        "--workspace", arm["workspace"],
        "--corpus-root", str(Path(arm["corpus_root"])),
        "--case", name,
        "--repository", repository,
        "--revision", revision,
        "--report", str(run_path),
        "--arm", arm["arm"],
        "--runs", str(runs),
        "--acquisition", acquisition,
    ]
    if arm.get("registry"):
        command.extend(["--registry", str(arm["registry"])])
    if arm.get("checkpoint"):
        command.extend(["--checkpoint", str(arm["checkpoint"])])
    if arm.get("semantic_cache"):
        command.append("--cache")
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [
        arm["workspace"], env.get("PYTHONPATH", ""),
    ]))
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            cwd=arm["workspace"],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            f"$ {' '.join(command)}\n"
            f"exit={completed.returncode} elapsed_ms={elapsed_ms}\n"
            f"--- stdout ---\n{completed.stdout}\n--- stderr ---\n{completed.stderr}\n",
            encoding="utf-8",
        )
        if not run_path.is_file():
            return {
                "schema": SCHEMA,
                "arm": arm["arm"],
                "case": name,
                "repository": repository,
                "revision": revision,
                "status": "FAILED",
                "error": f"worker produced no report (exit {completed.returncode})",
                "worker_elapsed_ms": elapsed_ms,
                "log": str(log_path),
                "runs": [],
            }
        payload = json.loads(run_path.read_text(encoding="utf-8"))
        payload["worker_elapsed_ms"] = elapsed_ms
        payload["log"] = str(log_path)
        return payload
    except subprocess.TimeoutExpired as exc:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            f"$ {' '.join(command)}\ntimeout={timeout_seconds}s\n{exc}\n",
            encoding="utf-8",
        )
        return {
            "schema": SCHEMA,
            "arm": arm["arm"],
            "case": name,
            "repository": repository,
            "revision": revision,
            "status": "FAILED",
            "error": f"worker timed out after {timeout_seconds}s",
            "log": str(log_path),
            "runs": [],
        }


def _aggregate(runs: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for run in runs:
        if run.get("mode") == "prime":
            continue
        groups.setdefault(
            (str(run.get("arm")), str(run.get("case")), str(run.get("mode"))), []
        ).append(run)
    aggregates = []
    for (arm, case, mode), values in sorted(groups.items()):
        completed = [value for value in values if value.get("status") == "COMPLETED"]
        elapsed = [float(value["elapsed_ms"]) for value in completed if value.get("elapsed_ms") is not None]
        cpu = [float(value["cpu_ms"]) for value in completed if value.get("cpu_ms") is not None]
        rss = [int(value["peak_rss_bytes"]) for value in completed if value.get("peak_rss_bytes")]
        findings = [int(value["findings_count"]) for value in completed if value.get("findings_count") is not None]
        digests = {value.get("findings_digest") for value in completed}
        p50 = _percentile(elapsed, 0.50)
        aggregates.append({
            "arm": arm,
            "case": case,
            "mode": mode,
            "samples": len(completed),
            "failed_samples": len(values) - len(completed),
            "elapsed_ms": {
                "p50": round(p50, 3) if p50 is not None else None,
                "p95": round(_percentile(elapsed, 0.95), 3) if elapsed else None,
                "p99": round(_percentile(elapsed, 0.99), 3) if elapsed else None,
                "min": round(min(elapsed), 3) if elapsed else None,
                "max": round(max(elapsed), 3) if elapsed else None,
            },
            "throughput_scans_per_minute": round(60000.0 / p50, 3) if p50 else None,
            "cpu_ms_p50": round(_percentile(cpu, 0.50), 3) if cpu else None,
            "peak_rss_bytes_max": max(rss) if rss else None,
            "findings_min": min(findings) if findings else None,
            "findings_max": max(findings) if findings else None,
            "findings_digests": sorted(digest for digest in digests if digest),
            "findings_consistent": len(digests) == 1 if completed else None,
            "abstentions_total": sum(
                int(value.get("abstentions") or 0) for value in completed
            ),
        })
    return aggregates


def _comparisons(aggregates: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    indexed = {
        (item["arm"], item["case"], item["mode"]): item for item in aggregates
    }
    rows = []
    for (arm, case, mode), candidate in sorted(indexed.items()):
        if arm not in {"candidate-disabled", "candidate-cache"}:
            continue
        baseline = indexed.get(("original-main", case, mode))
        if baseline is None:
            continue
        baseline_p50 = baseline["elapsed_ms"]["p50"]
        candidate_p50 = candidate["elapsed_ms"]["p50"]
        baseline_cpu = baseline["cpu_ms_p50"]
        candidate_cpu = candidate["cpu_ms_p50"]
        rows.append({
            "case": case,
            "mode": mode,
            "candidate_arm": arm,
            "baseline_arm": "original-main",
            "elapsed_p50_delta_pct": (
                round((candidate_p50 - baseline_p50) / baseline_p50 * 100.0, 3)
                if baseline_p50 and candidate_p50 is not None else None
            ),
            "cpu_p50_delta_pct": (
                round((candidate_cpu - baseline_cpu) / baseline_cpu * 100.0, 3)
                if baseline_cpu and candidate_cpu is not None else None
            ),
            "findings_digest_match": (
                candidate["findings_digests"] == baseline["findings_digests"]
                if candidate["samples"] and baseline["samples"] else None
            ),
            "candidate_samples": candidate["samples"],
            "baseline_samples": baseline["samples"],
        })
    return rows


def _write_markdown(report: dict[str, Any], path: Path) -> None:
    lines = [
        "# RepoLens whole-engine benchmark",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        "## Method",
        "",
        *[f"- {item}" for item in report["methodology"]],
        "",
        "## Arms",
        "",
        "| Arm | Status | Application revision | Samples |",
        "| --- | --- | --- | --- |",
    ]
    for arm in report["arms"]:
        lines.append(
            f"| {arm['arm']} | {arm['status']} | "
            f"`{str(arm.get('application_revision') or '-')[:40]}` | "
            f"{arm.get('samples', 0)} |"
        )
    lines.extend([
        "",
        "## Measurements",
        "",
        "| Arm | Case | Mode | n | P50 ms | P95 ms | P99 ms | CPU P50 ms | Peak RSS MB | Findings | Consistent |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ])
    for item in report["aggregates"]:
        rss = item["peak_rss_bytes_max"]
        lines.append(
            f"| {item['arm']} | {item['case']} | {item['mode']} | {item['samples']} | "
            f"{item['elapsed_ms']['p50']} | {item['elapsed_ms']['p95']} | "
            f"{item['elapsed_ms']['p99']} | {item['cpu_ms_p50']} | "
            f"{round(rss / 1048576, 2) if rss else '-'} | "
            f"{item['findings_min']}-{item['findings_max']} | "
            f"{item['findings_consistent']} |"
        )
    lines.extend([
        "",
        "## Candidate vs original main",
        "",
        "| Case | Mode | Candidate | Elapsed P50 delta | CPU P50 delta | Same findings |",
        "| --- | --- | --- | ---: | ---: | --- |",
    ])
    for item in report["comparisons"]:
        lines.append(
            f"| {item['case']} | {item['mode']} | {item['candidate_arm']} | "
            f"{item['elapsed_p50_delta_pct']}% | {item['cpu_p50_delta_pct']}% | "
            f"{item['findings_digest_match']} |"
        )
    lines.extend([
        "",
        "## Not measured",
        "",
        "| Arm | Reason |",
        "| --- | --- |",
    ])
    for arm in report["arms"]:
        if arm["status"] != "MEASURED":
            lines.append(f"| {arm['arm']} | {arm.get('reason') or 'unavailable'} |")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.extend(["", "## Raw evidence", "", f"- `{path.parent / 'benchmark_report.json'}`", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def run_orchestrator(args: argparse.Namespace) -> int:
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    script = Path(__file__).resolve()
    cases = _cases_from_args(args)
    corpus_root = Path(args.corpus_root).resolve()

    candidate_workspace = Path(args.workspace).resolve()
    candidate_python = _workspace_python(candidate_workspace, args.candidate_python)
    original_workspace = Path(args.original_workspace).resolve() if args.original_workspace else None
    original_python = (
        _workspace_python(original_workspace, args.original_python)
        if original_workspace else None
    )

    cache_arm = _prepare_arm(
        "candidate-cache", candidate_workspace, candidate_python,
        registry=args.adaptive_registry or "",
        checkpoint=args.adaptive_checkpoint or "",
        cache=True,
    )
    if not args.adaptive_registry:
        cache_arm.update(
            status="NOT_MEASURED",
            reason="No provisioned adaptive registry with an approved version was supplied.",
        )
    arms = [
        _prepare_arm(
            "original-main", original_workspace, original_python,
        ),
        _prepare_arm(
            "candidate-disabled", candidate_workspace, candidate_python,
        ),
        cache_arm,
        _prepare_arm(
            "qualified-learned", None, None,
        ),
    ]
    arms[-1]["reason"] = (
        "No signed qualified candidate, external acceptance record and "
        "independently held validation corpus were supplied."
    )
    for arm in arms:
        arm["corpus_root"] = str(corpus_root)

    measured_arms = [arm for arm in arms if arm["status"] == "MEASURED"]
    validated_cases = []
    for case in cases:
        source = corpus_root / case[0]
        try:
            if _git("rev-parse", "HEAD", cwd=source) != case[2]:
                raise ValueError("corpus revision mismatch")
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            for arm in measured_arms:
                arm["status"] = "FAILED"
                arm["reason"] = f"corpus unavailable for {case[0]}: {type(exc).__name__}"
            continue
        validated_cases.append(case)

    runs: list[dict[str, Any]] = []
    for case in validated_cases:
        for repetition in range(args.repetitions):
            # Interleave arms within each repetition to limit thermal and load drift.
            for arm in measured_arms:
                payload = _invoke_worker(
                    script=script, arm=arm, case=case, output_dir=output_dir,
                    runs=1, acquisition=args.acquisition,
                    timeout_seconds=args.timeout_seconds,
                    label=f"cold-{repetition + 1}",
                )
                runs.extend(payload.get("runs") or [])
                if payload.get("status") != "COMPLETED":
                    arm.setdefault("worker_failures", []).append({
                        "case": case[0], "label": f"cold-{repetition + 1}",
                        "error": payload.get("error"), "log": payload.get("log"),
                    })
        if args.warm:
            for arm in measured_arms:
                payload = _invoke_worker(
                    script=script, arm=arm, case=case, output_dir=output_dir,
                    runs=2, acquisition=args.acquisition,
                    timeout_seconds=args.timeout_seconds,
                    label="warm",
                )
                runs.extend(payload.get("runs") or [])
                if payload.get("status") != "COMPLETED":
                    arm.setdefault("worker_failures", []).append({
                        "case": case[0], "label": "warm",
                        "error": payload.get("error"), "log": payload.get("log"),
                    })

    aggregates = _aggregate(runs)
    for arm in arms:
        arm["samples"] = sum(
            item["samples"] for item in aggregates if item["arm"] == arm["arm"]
        )
        if arm["status"] == "MEASURED" and arm["samples"] == 0:
            arm["status"] = "FAILED"
            arm["reason"] = "all benchmark samples failed"
    completed_runs = [run for run in runs if run.get("status") == "COMPLETED"]
    disposition = (
        "COMPLETED"
        if completed_runs and not any(arm["status"] == "FAILED" for arm in arms)
        else ("PARTIAL" if completed_runs else "FAILED")
    )
    report = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology": [
            "Executes the authenticated in-process scan worker used by the product API.",
            "Acquisition is a local byte-preserving copy of a pinned public Git snapshot; no network clone occurs during a run.",
            "Scanners, local models, cloud providers and GitHub delivery are disabled; the run must observe zero inference attempts.",
            "Cold is a fresh OS process and fresh SQLite state per sample.",
            "Warm repeats the scan in the same process after one prime scan; exact-analysis reuse may apply and is reported separately.",
            "Wall time is measured around scan execution, excluding provisioning and worker startup.",
            "CPU is process CPU time; peak memory is the process peak working set.",
            "Accuracy is not measured. Findings are recorded only for output-consistency comparison.",
        ],
        "environment": {
            "host_platform": platform.platform(),
            "python_version": platform.python_version(),
            "logical_cpus": os.cpu_count(),
            "corpus_root": str(corpus_root),
            "acquisition": args.acquisition,
            "repetitions": args.repetitions,
            "warm": args.warm,
            "database": "sqlite-in-memory (worker) with isolated per-process application database",
            "inference": "disabled",
            "scanner_binaries": "disabled",
        },
        "cases": [
            {"name": name, "repository": repository, "revision": revision,
             "corpus_head": _git("rev-parse", "HEAD", cwd=corpus_root / name)}
            for name, repository, revision in cases
        ],
        "arms": arms,
        "runs": runs,
        "aggregates": aggregates,
        "comparisons": _comparisons(aggregates),
        "limitations": [
            "Small sample size; P95 and P99 are nearest-rank observations, not confidence bounds.",
            "Windows development host with SQLite; PostgreSQL, pgvector, Redis and k3s were not provisioned.",
            "No qualified adaptive candidate, signed activation checkpoint or independent holdout was available.",
            "Warm samples may use the product's exact-analysis reuse path; they are not an external semantic-cache benchmark.",
            "No accuracy, precision or recall claim is made; these are performance and output-consistency measurements only.",
            "The corpus is a two-repository known-regression sample, not a representative or held-out benchmark.",
        ],
    }
    report_path = output_dir / "benchmark_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    _write_markdown(report, output_dir / "BENCHMARK_REPORT.md")
    print(json.dumps({
        "status": disposition,
        "report": str(report_path),
        "runs": len(runs),
        "completed_runs": len(completed_runs),
        "arms": {arm["arm"]: arm["status"] for arm in arms},
    }, indent=2))
    return 0 if disposition == "COMPLETED" else 1


def _worker_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Internal single-revision scan worker")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--corpus-root", required=True)
    parser.add_argument("--case", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--arm", required=True)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--registry", default="")
    parser.add_argument("--checkpoint", default="")
    parser.add_argument("--cache", action="store_true")
    parser.add_argument("--acquisition", choices=("copy", "clone"), default="copy")
    return parser


def _orchestrator_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-root", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--workspace", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--candidate-python")
    parser.add_argument("--original-workspace")
    parser.add_argument("--original-python")
    parser.add_argument("--cases", help="Comma-separated case names (default: all)")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--warm", action="store_true")
    parser.add_argument("--acquisition", choices=("copy", "clone"), default="copy")
    parser.add_argument("--timeout-seconds", type=int, default=2400)
    parser.add_argument("--adaptive-registry")
    parser.add_argument("--adaptive-checkpoint")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "worker":
        return run_worker(_worker_parser().parse_args(arguments[1:]))
    return run_orchestrator(_orchestrator_parser().parse_args(arguments))


if __name__ == "__main__":
    raise SystemExit(main())
