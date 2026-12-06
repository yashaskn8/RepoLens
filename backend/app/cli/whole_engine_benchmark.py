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
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Sequence
from unittest.mock import MagicMock, patch

SCHEMA = "repolens-whole-engine-benchmark/2"
CORPUS_SCHEMA = "repolens-benchmark-corpus/1"
SYNTHETIC_TEST_OWNER_ID = str(
    uuid.uuid5(uuid.NAMESPACE_DNS, "repolens.whole-engine-synthetic-test-owner")
)

DEFAULT_CASES: tuple[tuple[str, str, str], ...] = (
    ("humanize", "python-humanize/humanize", "2ddb5903cdc1c7e6eb6b083f4f99f73db50aecd9"),
    ("weaviate", "weaviate/weaviate-python-client", "3e548f8f9936fb907566f6e7e7eede40c5274b8b"),
    ("click", "pallets/click", "874ca2bc1c30d93a4ac6e36a15ed685eafe89097"),
    ("pluggy", "pytest-dev/pluggy", "fd08ab5f811a9b2fa9124ae8cbbd393221151e2c"),
    ("attrs", "python-attrs/attrs", "fbff14eeaf817e4b34e9c5727c8d546dc118a346"),
)

CASE_LICENSES = {
    "humanize": "MIT",
    "weaviate": "BSD-3-Clause",
    "click": "BSD-3-Clause",
    "pluggy": "MIT",
    "attrs": "MIT",
}
LICENSE_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt")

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


def _git_bytes(*args: str, cwd: Path) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(cwd), *args], env=_git_env(), timeout=60,
    )


def _corpus_entry(
    case: tuple[str, str, str], corpus_root: Path,
) -> dict[str, Any]:
    """Describe one pinned snapshot without executing or checking it out."""
    name, repository, revision = case
    source = corpus_root / name
    head = _git("rev-parse", "HEAD", cwd=source)
    if head != revision:
        raise ValueError(f"corpus revision mismatch for {name}")
    files = python_files = total_bytes = 0
    license_path: str | None = None
    license_names = {item.upper() for item in LICENSE_NAMES}
    for line in _git("ls-tree", "-r", "-l", "HEAD", cwd=source).splitlines():
        metadata, path = line.split("\t", 1)
        fields = metadata.split()
        files += 1
        if path.endswith(".py"):
            python_files += 1
        if len(fields) >= 4 and fields[3].isdigit():
            total_bytes += int(fields[3])
        if "/" not in path and path.upper() in license_names:
            license_path = path
    entry: dict[str, Any] = {
        "name": name,
        "repository": f"https://github.com/{repository}",
        "revision": revision,
        "license": CASE_LICENSES.get(name, "UNREVIEWED"),
        "license_file": license_path,
        "license_sha256": (
            hashlib.sha256(_git_bytes("show", f"HEAD:{license_path}", cwd=source)).hexdigest()
            if license_path else None
        ),
        "files": files,
        "python_files": python_files,
        "source_bytes": total_bytes,
    }
    entry["snapshot_digest"] = _sha256_json(entry)
    return entry


def _corpus_manifest(
    cases: Sequence[tuple[str, str, str]], corpus_root: Path,
) -> dict[str, Any]:
    entries = [_corpus_entry(case, corpus_root) for case in cases]
    return {
        "schema": CORPUS_SCHEMA,
        "selection": (
            "Public permissively licensed Python repositories pinned to immutable "
            "commits. Selected for small-to-medium source size and pipeline coverage, "
            "not as a representative or held-out sample."
        ),
        "cases": entries,
        "manifest_digest": _sha256_json(entries),
    }


def _variability(values: Sequence[float]) -> dict[str, float | None]:
    if not values:
        return {
            "mean": None, "stdev": None, "cv_pct": None,
            "mad": None, "iqr": None, "range": None,
        }
    mean = statistics.fmean(values)
    stdev = statistics.stdev(values) if len(values) > 1 else 0.0
    median = statistics.median(values)
    q1 = _percentile(values, 0.25)
    q3 = _percentile(values, 0.75)
    return {
        "mean": round(mean, 3),
        "stdev": round(stdev, 3),
        "cv_pct": round(stdev / mean * 100.0, 3) if mean else None,
        "mad": round(statistics.median([abs(value - median) for value in values]), 3),
        "iqr": round(q3 - q1, 3) if q1 is not None and q3 is not None else None,
        "range": round(max(values) - min(values), 3),
    }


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
        summary["vocabulary"] = report.get("vocabulary")
        advisories = report.get("advisories")
        facts = report.get("facts")
        summary["advisory_count"] = len(advisories) if isinstance(advisories, list) else 0
        summary["hypothesis_count"] = summary["advisory_count"]
        summary["facts_count"] = len(facts) if isinstance(facts, list) else 0
        summary["coverage"] = report.get("coverage")
        summary["report_digest"] = _sha256_json(report)
    portfolio = value.get("portfolio")
    if isinstance(portfolio, dict):
        summary["portfolio_digest"] = _sha256_json(portfolio)
    cache_meta = metadata.get("adaptive_semantic_cache")
    if isinstance(cache_meta, dict):
        summary["semantic_cache"] = dict(cache_meta)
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
    git_counts: Counter[str] = Counter()
    orig_popen = subprocess.Popen

    def _counted_popen(args, *popen_args, **popen_kwargs):
        seq = list(args) if isinstance(args, (list, tuple)) else str(args).split()
        exe = Path(str(seq[0])).stem.lower() if seq else ""
        if exe == "git":
            sub = next(
                (str(tok) for tok in seq[1:] if str(tok) in ("ls-tree", "cat-file", "rev-parse", "status", "ls-files", "checkout", "clone")),
                "other",
            )
            git_counts["total"] += 1
            git_counts[sub] += 1
        return orig_popen(args, *popen_args, **popen_kwargs)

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
            with patch.object(subprocess, "Popen", side_effect=_counted_popen):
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
            exact_reuse = metadata.get("exact_analysis_reuse")
            index_cov = metadata.get("index_coverage") or {}
            analysis_scope = metadata.get("analysis_scope") or {}
            files_analyzed = int(
                index_cov.get("indexed_files")
                or analysis_scope.get("files_processed")
                or 0
            )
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
                "files_analyzed": files_analyzed,
                "exact_analysis_reuse": (
                    dict(exact_reuse)
                    if isinstance(exact_reuse, dict)
                    else {"reused": False, "copied_verified_findings": 0}
                ),
                "findings_count": len(rows),
                "findings_digest": _sha256_json(rows),
                "findings": rows,
                "verdict_counts": dict(sorted(verdicts.items())),
                "abstentions": verdicts.get("POSSIBLE", 0),
                "coverage": {key: metadata.get(key) for key in COVERAGE_KEYS},
                "adaptive_analysis": _adaptive_summary(metadata),
                "adaptive_semantic_cache": metadata.get("adaptive_semantic_cache"),
                "git_subprocesses": dict(sorted(git_counts.items())),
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
            if args.owner_user_id and user.id != args.owner_user_id:
                user.id = args.owner_user_id
                db.commit()
                db.refresh(user)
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
    owner_user_id: str = "",
    cache: bool = False,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "arm": name,
        "workspace": str(workspace) if workspace else None,
        "python": str(python) if python else None,
        "registry": str(registry or ""),
        "checkpoint": str(checkpoint or ""),
        "owner_user_id": str(owner_user_id or ""),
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
    if arm.get("owner_user_id"):
        command.extend(["--owner-user-id", str(arm["owner_user_id"])])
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
        files_vals = [int(value.get("files_analyzed") or 0) for value in completed]
        exact_reuse_hits = sum(
            1 for value in completed
            if isinstance(value.get("exact_analysis_reuse"), dict)
            and value["exact_analysis_reuse"].get("reused") is True
        )
        adaptive_rows = [
            value["adaptive_analysis"] for value in completed
            if isinstance(value.get("adaptive_analysis"), dict)
        ]
        adaptive_completed = sum(1 for row in adaptive_rows if row.get("status") == "completed")
        advisories_total = sum(int(row.get("advisory_count") or 0) for row in adaptive_rows)
        facts_total = sum(int(row.get("facts_count") or 0) for row in adaptive_rows)
        cache_rows = [
            value["adaptive_semantic_cache"] for value in completed
            if isinstance(value.get("adaptive_semantic_cache"), dict)
        ]
        cache_hits_total = sum(int(row.get("hits") or 0) for row in cache_rows)
        cache_misses_total = sum(int(row.get("misses") or 0) for row in cache_rows)
        git_total_vals = [
            int(value["git_subprocesses"].get("total", 0))
            for value in completed
            if isinstance(value.get("git_subprocesses"), dict)
        ]
        git_lstree_vals = [
            int(value["git_subprocesses"].get("ls-tree", 0))
            for value in completed
            if isinstance(value.get("git_subprocesses"), dict)
        ]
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
                **_variability(elapsed),
            },
            "throughput_scans_per_minute": round(60000.0 / p50, 3) if p50 else None,
            "cpu_ms_p50": round(_percentile(cpu, 0.50), 3) if cpu else None,
            "cpu_ms": _variability(cpu),
            "peak_rss_bytes_max": max(rss) if rss else None,
            "files_analyzed": max(files_vals) if files_vals else 0,
            "findings_min": min(findings) if findings else None,
            "findings_max": max(findings) if findings else None,
            "findings_digests": sorted(digest for digest in digests if digest),
            "findings_consistent": len(digests) == 1 if completed else None,
            "abstentions_total": sum(
                int(value.get("abstentions") or 0) for value in completed
            ),
            "exact_reuse_hits": exact_reuse_hits,
            "adaptive_completed": adaptive_completed,
            "adaptive_advisories_total": advisories_total,
            "adaptive_facts_total": facts_total,
            "semantic_cache_hits_total": cache_hits_total,
            "semantic_cache_misses_total": cache_misses_total,
            "git_subprocesses_p50": _percentile(git_total_vals, 0.50) if git_total_vals else None,
            "git_ls_tree_p50": _percentile(git_lstree_vals, 0.50) if git_lstree_vals else None,
        })
    return aggregates


def _compare_pair(
    candidate: dict[str, Any],
    baseline: dict[str, Any],
    *,
    case: str,
    mode: str,
    baseline_arm: str,
) -> dict[str, Any]:
    baseline_p50 = baseline["elapsed_ms"]["p50"]
    candidate_p50 = candidate["elapsed_ms"]["p50"]
    baseline_cpu = baseline["cpu_ms_p50"]
    candidate_cpu = candidate["cpu_ms_p50"]
    candidate_range = (
        candidate["elapsed_ms"]["min"], candidate["elapsed_ms"]["max"]
    )
    baseline_range = (
        baseline["elapsed_ms"]["min"], baseline["elapsed_ms"]["max"]
    )
    return {
        "case": case,
        "mode": mode,
        "candidate_arm": candidate["arm"],
        "baseline_arm": baseline_arm,
        "elapsed_p50_delta_pct": (
            round((candidate_p50 - baseline_p50) / baseline_p50 * 100.0, 3)
            if baseline_p50 and candidate_p50 is not None else None
        ),
        "cpu_p50_delta_pct": (
            round((candidate_cpu - baseline_cpu) / baseline_cpu * 100.0, 3)
            if baseline_cpu and candidate_cpu is not None else None
        ),
        "candidate_cv_pct": candidate["elapsed_ms"]["cv_pct"],
        "baseline_cv_pct": baseline["elapsed_ms"]["cv_pct"],
        "elapsed_ranges_overlap": (
            candidate_range[0] <= baseline_range[1]
            and baseline_range[0] <= candidate_range[1]
            if None not in candidate_range + baseline_range else None
        ),
        "findings_digest_match": (
            candidate["findings_digests"] == baseline["findings_digests"]
            if candidate["samples"] and baseline["samples"] else None
        ),
        "candidate_samples": candidate["samples"],
        "baseline_samples": baseline["samples"],
    }


def _comparisons(aggregates: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    indexed = {
        (item["arm"], item["case"], item["mode"]): item for item in aggregates
    }
    rows = []
    for (arm, case, mode), candidate in sorted(indexed.items()):
        if arm in {"candidate-disabled", "candidate-adaptive-test", "candidate-cache"}:
            baseline = indexed.get(("original-main", case, mode))
            if baseline is not None:
                rows.append(_compare_pair(candidate, baseline, case=case, mode=mode, baseline_arm="original-main"))
        if arm == "candidate-adaptive-test":
            disabled = indexed.get(("candidate-disabled", case, mode))
            if disabled is not None:
                rows.append(_compare_pair(candidate, disabled, case=case, mode=mode, baseline_arm="candidate-disabled"))
        if arm == "candidate-cache":
            adaptive = indexed.get(("candidate-adaptive-test", case, mode))
            if adaptive is not None:
                rows.append(_compare_pair(candidate, adaptive, case=case, mode=mode, baseline_arm="candidate-adaptive-test"))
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
        "## Corpus",
        "",
        "| Case | Repository | Pin | License | Python files | Snapshot digest |",
        "| --- | --- | --- | --- | ---: | --- |",
    ])
    for entry in report["corpus_manifest"]["cases"]:
        lines.append(
            f"| {entry['name']} | {entry['repository']} | "
            f"`{entry['revision'][:40]}` | {entry['license']} | "
            f"{entry['python_files']} | `{entry['snapshot_digest'][:16]}` |"
        )
    lines.extend([
        "",
        "## Measurements",
        "",
        "| Arm | Case | Mode | n | P50 ms | P95 ms | P99 ms | CV % | CPU P50 ms | Peak RSS MB | Files | Findings | Exact Reuse | Adaptive OK | Advisories | Cache Hit/Miss | Git Spawns (ls-tree) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- | --- |",
    ])
    for item in report["aggregates"]:
        rss = item["peak_rss_bytes_max"]
        git_tot = item.get("git_subprocesses_p50")
        git_lt = item.get("git_ls_tree_p50")
        git_col = f"{int(git_tot)} ({int(git_lt or 0)})" if git_tot is not None else "-"
        lines.append(
            f"| {item['arm']} | {item['case']} | {item['mode']} | {item['samples']} | "
            f"{item['elapsed_ms']['p50']} | {item['elapsed_ms']['p95']} | "
            f"{item['elapsed_ms']['p99']} | {item['elapsed_ms']['cv_pct']} | "
            f"{item['cpu_ms_p50']} | "
            f"{round(rss / 1048576, 2) if rss else '-'} | "
            f"{item.get('files_analyzed', 0)} | "
            f"{item['findings_min']}-{item['findings_max']} | "
            f"{item.get('exact_reuse_hits', 0)} | "
            f"{item.get('adaptive_completed', 0)} | "
            f"{item.get('adaptive_advisories_total', 0)} | "
            f"{item.get('semantic_cache_hits_total', 0)}/{item.get('semantic_cache_misses_total', 0)} | "
            f"{git_col} |"
        )
    lines.extend([
        "",
        "## Pairwise Comparisons",
        "",
        "| Case | Mode | Candidate | Baseline | Elapsed P50 delta | CPU P50 delta | Candidate CV % | Baseline CV % | Ranges overlap | Same findings |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
    ])
    for item in report["comparisons"]:
        lines.append(
            f"| {item['case']} | {item['mode']} | {item['candidate_arm']} | {item['baseline_arm']} | "
            f"{item['elapsed_p50_delta_pct']}% | {item['cpu_p50_delta_pct']}% | "
            f"{item['candidate_cv_pct']} | {item['baseline_cv_pct']} | "
            f"{item['elapsed_ranges_overlap']} | {item['findings_digest_match']} |"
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
    lines.extend([
        "", "## Raw evidence", "",
        f"- `{path.parent / 'benchmark_report.json'}`",
        f"- `{path.parent / 'CORPUS_MANIFEST.json'}`",
        f"- Run records: `{path.parent / 'runs'}`",
        f"- Worker logs: `{path.parent / 'logs'}`",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def _provision_synthetic_test_registry(base_dir: Path, owner_user_id: str) -> dict[str, Any]:
    """Provision an isolated synthetic test registry + external checkpoint (never independent accuracy)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.checkpoint import authority_checkpoint
    from app.adaptive.core import Example, Fact, LocalKnowledge, canonical, digest
    from app.adaptive.experience import approval_statement, review_statement
    from app.adaptive.scan_bridge import scan_owner_scope
    from app.ingestion.schemas import AnalysisScope, FileEntry, RepositoryManifest

    if base_dir.exists():
        def _clear_readonly(func, path, _exc_info):
            os.chmod(path, 0o700)
            func(path)

        shutil.rmtree(base_dir, onexc=_clear_readonly)
    registry_dir = base_dir / "registries"
    checkpoint_dir = base_dir / "checkpoints"
    fixtures_dir = base_dir / "fixtures"
    registry_dir.mkdir(parents=True)
    checkpoint_dir.mkdir(parents=True)
    fixtures_dir.mkdir(parents=True)

    owner = scan_owner_scope(owner_user_id)
    db = LocalKnowledge(
        registry_dir / f"{owner}.sqlite3",
        owner,
        digest("whole-engine-synthetic-test-experiment"),
    )
    try:
        dev_key = Ed25519PrivateKey.generate()
        val_key = Ed25519PrivateKey.generate()
        app_key = Ed25519PrivateKey.generate()
        db.enroll_reviewers(
            dev_key.public_key().public_bytes_raw().hex(),
            val_key.public_key().public_bytes_raw().hex(),
        )
        db.enroll_approver(app_key.public_key().public_bytes_raw().hex())

        def make_fixture(name: str, url: str):
            root = fixtures_dir / name
            root.mkdir()
            bodies = {
                "positive.py": f"# {name}\ndef f() -> int:\n    return None\n",
                "negative.py": f"# {name}\ndef f() -> int:\n    return 1\n",
                "ambiguous.py": f"# {name}\ndef f():\n    return None\n",
            }
            entries = []
            for rel, content in bodies.items():
                raw = content.encode("utf-8")
                (root / rel).write_bytes(raw)
                entries.append(FileEntry(
                    path=rel, language="python", size_bytes=len(raw),
                    content_sha256=hashlib.sha256(raw).hexdigest(),
                ))
            for cmd in (
                ["init", "-q"],
                ["config", "user.email", "synthetic@example.invalid"],
                ["config", "user.name", "Synthetic Test Authority"],
                ["config", "core.autocrlf", "false"],
                ["add", "."],
                ["commit", "-qm", "synthetic fixture"],
            ):
                subprocess.run(["git", "-C", str(root), *cmd], env=_git_env(), check=True, timeout=60)
            rev = _git("rev-parse", "HEAD", cwd=root)
            return root, RepositoryManifest(
                repository_url=url, commit_hash=rev, commit_sha=rev,
                files=entries, total_files=len(entries),
                total_size_bytes=sum(e.size_bytes for e in entries),
                analysis_scope=AnalysisScope(),
            )

        def label_for(fact: dict[str, Any]) -> str:
            if fact["annotation"] == "unknown":
                return "ambiguous"
            return "positive" if fact["returned"] == "none" else "negative"

        def sign_review(report: dict[str, Any], fact: dict[str, Any], label: str, partition: str, key) -> dict[str, Any]:
            identity = Fact(**fact).identity
            payload = {
                "report": report["report_digest"], "fact": identity,
                "label": label, "partition": partition,
                "evidence": digest(["synthetic-bench-review", report["report_digest"], identity]),
            }
            stmt = review_statement(owner=db.owner, scope=db.scope, **payload)
            return {**payload, "signature": key.sign(canonical(stmt).encode("ascii")).hex()}

        for idx in range(2):
            root, manifest = make_fixture(f"dev-{idx}", f"https://example.invalid/synthetic/dev-{idx}")
            rep = db.capture_manifest(str(root), manifest)
            for fact in rep["facts"]:
                db.record_review(**sign_review(rep, fact, label_for(fact), "development", dev_key))
        proposal = db.propose()
        if not proposal:
            raise RuntimeError("synthetic test registry failed to synthesize proposal")

        val_args = []
        val_examples = []
        for idx in range(2):
            root, manifest = make_fixture(f"val-{idx}", f"https://example.invalid/synthetic/val-{idx}")
            rep = db.capture_manifest(str(root), manifest)
            for fact in rep["facts"]:
                lbl = label_for(fact)
                args = sign_review(rep, fact, lbl, "validation", val_key)
                stmt = review_statement(
                    owner=db.owner, scope=db.scope,
                    **{k: v for k, v in args.items() if k != "signature"},
                )
                receipt = digest({"statement": stmt, "signature": args["signature"]})
                val_examples.append(Example(Fact(**fact), lbl, receipt, "validation"))
                val_args.append(args)
        db.seal_validation(proposal, db.corpus_digest(val_examples))
        for args in val_args:
            db.record_review(**args)
        qual = db.validate(proposal)
        if not qual["passed"]:
            raise RuntimeError("synthetic validation failed")
        ev = digest("synthetic-test-activation")
        app_stmt = approval_statement(
            owner=db.owner, scope=db.scope, action="activate", expected_version=None,
            proposal=proposal, qualification=qual["qualification_digest"],
            target_version=None, evidence=ev,
        )
        version = db.apply_approval(
            action="activate", expected_version=None, proposal=proposal,
            qualification=qual["qualification_digest"], target_version=None,
            evidence=ev, signature=app_key.sign(canonical(app_stmt).encode("ascii")).hex(),
        )
        db.verify_scan_version(version)
        with db.db:
            db.db.execute("BEGIN")
            checkpoint = authority_checkpoint(db)
        (checkpoint_dir / f"{owner}.json").write_text(
            json.dumps(checkpoint, indent=2, sort_keys=True), encoding="utf-8",
        )
        return {
            "classification": "SYNTHETIC_TEST_ONLY",
            "signing_authority": "EPHEMERAL_TEST_KEYS_NOT_PERSISTED",
            "accuracy_measured": False,
            "independent_validation": False,
            "registry": str(registry_dir),
            "checkpoint": str(checkpoint_dir),
            "owner_user_id": owner_user_id,
            "owner_scope": owner,
            "version": version,
            "proposal": proposal,
            "qualification_digest": qual["qualification_digest"],
        }
    finally:
        db.close()


def run_orchestrator(args: argparse.Namespace) -> int:
    if not 1 <= args.repetitions <= 10:
        raise SystemExit("--repetitions must be between 1 and 10")
    if not 1 <= args.warm_samples <= 5:
        raise SystemExit("--warm-samples must be between 1 and 5")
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

    owner_id = args.adaptive_owner_id or ""
    registry_path = args.adaptive_registry or ""
    checkpoint_path = args.adaptive_checkpoint or ""
    synthetic_info = None
    if args.provision_synthetic_test_registry:
        owner_id = owner_id or SYNTHETIC_TEST_OWNER_ID
        synthetic_info = _provision_synthetic_test_registry(
            output_dir / "synthetic_test_registry", owner_id,
        )
        registry_path = synthetic_info["registry"]
        checkpoint_path = synthetic_info["checkpoint"]

    adaptive_arm = _prepare_arm(
        "candidate-adaptive-test", candidate_workspace, candidate_python,
        registry=registry_path, checkpoint=checkpoint_path,
        owner_user_id=owner_id, cache=False,
    )
    cache_arm = _prepare_arm(
        "candidate-cache", candidate_workspace, candidate_python,
        registry=registry_path, checkpoint=checkpoint_path,
        owner_user_id=owner_id, cache=True,
    )
    if not registry_path:
        for extra in (adaptive_arm, cache_arm):
            extra.update(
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
        adaptive_arm,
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
                    runs=args.warm_samples + 1, acquisition=args.acquisition,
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
    corpus_manifest = _corpus_manifest(validated_cases, corpus_root)
    corpus_manifest_path = output_dir / "CORPUS_MANIFEST.json"
    corpus_manifest_path.write_text(
        json.dumps(corpus_manifest, indent=2, default=str) + "\n", encoding="utf-8"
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
            "Arms are interleaved within each repetition to limit thermal and load drift.",
            "Wall time is measured around scan execution, excluding provisioning and worker startup.",
            "CPU is process CPU time; peak memory is the process peak working set.",
            "Variability is reported as standard deviation, coefficient of variation, median absolute deviation, IQR and range.",
            f"Corpus snapshots are bound by one manifest digest: {corpus_manifest['manifest_digest']}.",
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
            "warm_samples_per_arm_case": args.warm_samples if args.warm else 0,
            "database": "sqlite-in-memory (worker) with isolated per-process application database",
            "inference": "disabled",
            "scanner_binaries": "disabled",
        },
        "corpus_manifest": corpus_manifest,
        "synthetic_test_registry": synthetic_info,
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
            f"The corpus is a {len(validated_cases)}-repository convenience sample selected for size and coverage, not a representative or held-out benchmark.",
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
    parser.add_argument("--owner-user-id", default="")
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
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--warm", action="store_true")
    parser.add_argument("--warm-samples", type=int, default=3)
    parser.add_argument("--acquisition", choices=("copy", "clone"), default="copy")
    parser.add_argument("--timeout-seconds", type=int, default=2400)
    parser.add_argument("--adaptive-registry")
    parser.add_argument("--adaptive-checkpoint")
    parser.add_argument("--adaptive-owner-id")
    parser.add_argument("--provision-synthetic-test-registry", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "worker":
        return run_worker(_worker_parser().parse_args(arguments[1:]))
    return run_orchestrator(_orchestrator_parser().parse_args(arguments))


if __name__ == "__main__":
    raise SystemExit(main())
