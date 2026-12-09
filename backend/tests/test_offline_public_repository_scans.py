"""Opt-in authenticated scans of real, pre-provisioned Git snapshots.

Only acquisition and dispatch are substituted by the local test harness.
No inference, scanner result, finding, evidence, or analysis graph is mocked.
This is a two-case known-regression observation, not a held-out benchmark.
"""

import json
import hashlib
import platform
from functools import wraps
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from unittest.mock import MagicMock, patch

import pytest

from app.api.routes.scans import execute_background_scan
from app.core.config import get_settings
from app.ingestion.clone import safe_git_environment
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from app.services.finding_grounding import is_canonical_confirmed_finding
from tests.conftest import TestingSessionLocal
from tests.test_e2e_correctness_release_gate import e2e_client  # noqa: F401


CASES = [
    ("humanize", "python-humanize/humanize", "2ddb5903cdc1c7e6eb6b083f4f99f73db50aecd9"),
    ("weaviate", "weaviate/weaviate-python-client", "3e548f8f9936fb907566f6e7e7eede40c5274b8b"),
]


# Independent production-source coverage observations, not labeled accuracy cases.
PRODUCTION_PORTFOLIO = {
    "wealthgenie": ("wealthgenie", "yashaskn8/Wealthgenie", "69a2470727f265d4303e4f8507eb0735a2a1ad90"),
    "django": ("django", "django/django", "936ffb0bbeae533b8abbd8b8053b3c880e58f6a6"),
    "fastapi": ("fastapi", "fastapi/fastapi", "8e36534d99c08c75ee1cbaa76c2e902235bfe402"),
    "celery": ("celery", "celery/celery", "26ac5f57add029f77c4c667ebc944b78a53e04d8"),
    "nest": ("nest", "nestjs/nest", "18326f418519b732805a8fbea0974fabf5189bf3"),
}
portfolio_target = os.environ.get("REPOLENS_OFFLINE_PORTFOLIO")
if portfolio_target:
    CASES = [PRODUCTION_PORTFOLIO[portfolio_target]]


@pytest.mark.skipif(not os.environ.get("REPOLENS_OFFLINE_CORPUS"), reason="requires provisioned public corpus")
@pytest.mark.asyncio
@pytest.mark.parametrize("name,repository,revision", CASES)
async def test_preprovisioned_public_scan(e2e_client, tmp_path, monkeypatch, name, repository, revision):
    settings = get_settings()
    assert settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    assert not settings.LOCAL_LLM_ENABLED
    assert not settings.LOCAL_EMBEDDING_ENABLED
    assert not any(getattr(settings, key) for key in (
        "GEMINI_API_KEY", "NVIDIA_API_KEY", "GROQ_API_KEY", "HUGGINGFACE_API_KEY",
        "CLOUDFLARE_API_TOKEN", "MISTRAL_API_KEY", "OPENROUTER_API_KEY", "COHERE_API_KEY",
    ))
    # Observe real entrypoints without supplying synthetic inference responses.
    from app.llm.router import LLMRouter
    from app.llm.gateway import CapabilityAIGateway
    from app.embeddings.service import LocalEmbeddingService
    from app.embeddings.adapter import LocalEmbeddingAdapter
    from app.indexing.embeddings import (
        NvidiaEmbeddingAdapter, HuggingFaceEmbeddingAdapter, CohereEmbeddingAdapter,
    )
    attempts = {}

    def observe(cls, name, *, asynchronous):
        original = getattr(cls, name)
        key = f"{cls.__name__}.{name}"
        attempts[key] = 0
        if asynchronous:
            @wraps(original)
            async def wrapped(*args, **kwargs):
                attempts[key] += 1
                return await original(*args, **kwargs)
        else:
            @wraps(original)
            def wrapped(*args, **kwargs):
                attempts[key] += 1
                return original(*args, **kwargs)
        monkeypatch.setattr(cls, name, wrapped)

    observe(LLMRouter, "generate", asynchronous=True)
    observe(CapabilityAIGateway, "generate", asynchronous=True)
    observe(LocalEmbeddingService, "_ensure_loaded", asynchronous=False)
    for adapter in (LocalEmbeddingAdapter, NvidiaEmbeddingAdapter,
                    HuggingFaceEmbeddingAdapter, CohereEmbeddingAdapter):
        observe(adapter, "embed", asynchronous=True)

    source = Path(os.environ["REPOLENS_OFFLINE_CORPUS"]) / name
    assert source.is_dir()
    git_env = safe_git_environment()

    def head(path):
        return subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "HEAD"], env=git_env,
            text=True, timeout=15,
        ).strip()

    assert head(source) == revision
    backend = Path(__file__).resolve().parents[1]
    application_revision = head(backend)
    lock_digest = hashlib.sha256((backend / "uv.lock").read_bytes()).hexdigest()
    workspaces = []
    repo_url = f"https://github.com/{repository}.git"

    def acquire(repo_url, branch=None, **kwargs):
        assert repo_url == f"https://github.com/{repository}.git"
        dest = tempfile.mkdtemp(prefix="repolens-offline-scan-")
        workspaces.append(dest)
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "clone", "--no-local", "--no-checkout",
             "--", str(source), dest],
            env=git_env, check=True, capture_output=True, timeout=60,
        )
        subprocess.run(
            ["git", "-C", dest, "-c", "core.autocrlf=false", "checkout", "--detach", revision],
            env=git_env, check=True, capture_output=True, timeout=30,
        )
        assert head(dest) == revision
        return dest, revision

    started = time.perf_counter()
    try:
        with patch("app.api.routes.scans.SessionLocal", side_effect=TestingSessionLocal), \
             patch("app.api.routes.scans.clone_repository", side_effect=acquire), \
             patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan", return_value=MagicMock()):
            created = e2e_client.post("/api/v1/scans", json={"repository_url": repo_url})
            assert created.status_code == 202, created.text
            scan_id = created.json()["id"]
            await execute_background_scan(
                scan_id=scan_id, repo_url=repo_url, branch=None,
                checkpoint_db_path=str(tmp_path / "checkpoint.sqlite"),
            )

        db = TestingSessionLocal()
        try:
            scan = db.get(ScanModel, scan_id)
            assert scan is not None
            metadata = scan.model_metadata or {}
            findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
            report = {
                "scope": "AUTHENTICATED_PREPROVISIONED_PUBLIC_REPOSITORY_SCAN",
                "repository": repository, "expected_revision": revision,
                "actual_revision": scan.commit_hash, "status": scan.status,
                "elapsed_ms": (time.perf_counter() - started) * 1000,
                "execution_mode": settings.AI_EXECUTION_MODE,
                "application_revision": application_revision,
                "dependency_lock_sha256": lock_digest,
                "python_version": platform.python_version(),
                "platform": platform.system(),
                "measurement_kind": "SOURCE_COVERAGE_NOT_ACCURACY",
                "workflow_completion_status": metadata.get("workflow_completion_status"),
                "cloud_budget": metadata.get("ai_cloud_budget"),
                "scanner_coverage": metadata.get("scanner_coverage"),
                "candidate_selection_coverage": metadata.get("candidate_selection_coverage"),
                "ai_admission": metadata.get("ai_admission"),
                "graph_coverage": metadata.get("graph_coverage"),
                "retrieval_coverage": metadata.get("retrieval_coverage"),
                "timing_scope": "API submission and in-process scan worker; excludes provisioning and server startup",
                "external_network_policy": "loopback-only namespace in qualification workflow",
                "external_connection_attempts_measured": False,
                "observed_inference_entrypoints": dict(attempts),
                "inference_entrypoint_attempts": sum(attempts.values()),
                "repository_wide_precision_measured": False,
                "index_coverage": metadata.get("index_coverage"),
                "analysis_scope": metadata.get("analysis_scope"),
                "verification_summary": metadata.get("verification_summary"),
                "findings": [
                    {
                        "title": f.title, "description": f.description,
                        "category": f.category, "rule_id": f.rule_id,
                        "detector": f.detector_id, "verdict": f.verification_verdict,
                        "evidence": [
                            {"path": e.file_path, "start": e.start_line, "end": e.end_line}
                            for e in f.evidences
                        ],
                    } for f in findings
                ],
            }
            if os.environ.get("REPOLENS_DEEPRESOLVE_QUALIFICATION") == "1":
                # This measures behavior on real repositories, not independent
                # ground-truth accuracy. Do not treat confirmed scan findings
                # as independent retrieval labels or expose third-party details.
                from app.api.routes import deepresolve
                from types import SimpleNamespace

                monkeypatch.setattr(deepresolve, "get_settings", lambda: SimpleNamespace(
                    DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=False))
                selected = sorted(findings, key=lambda f: (
                    f.detector_id not in {"ROUNDING_UNIT_BOUNDARY", "ASYNC_BLOCKING_CALL"},
                    f.detector_id or "", min((e.file_path, e.start_line or 0) for e in f.evidences), f.id))[:12]
                counts = {"selected": len(selected), "available": 0, "unavailable": 0,
                          "recorded_static_mismatch": 0, "recorded_static_witness": 0, "unknown": 0, "source_available": 0}
                before = dict(attempts)
                start_investigation = time.perf_counter()
                for finding in selected:
                    response = e2e_client.get(f"/api/v1/deepresolve/{finding.id}")
                    assert response.status_code in (200, 409), response.status_code
                    if response.status_code == 409:
                        counts["unavailable"] += 1
                        continue
                    data = response.json()
                    assert data["finding_id"] == finding.id and data["revision"] == revision
                    assert data["analysis_mode"] == "DETERMINISTIC_PREVIEW"
                    assert data["status"] in ("UNKNOWN", "RECORDED_STATIC_MISMATCH", "RECORDED_STATIC_WITNESS")
                    assert (data["root_cause"] is None) == (data["status"] == "UNKNOWN")
                    counts["available"] += 1
                    counts[data["status"].lower()] += 1
                    counts["source_available"] += data.get("source_index_status") == "AVAILABLE_PARTIAL"
                assert attempts == before, attempts
                report["deepresolve"] = {
                    **counts, "elapsed_ms": (time.perf_counter() - start_investigation) * 1000,
                    "observed_inference_entrypoint_attempts": sum(attempts[k] - before[k] for k in before),
                    "independent_accuracy_measured": False,
                }
                from app.benchmarks.deepresolve_public_symbols import CASES as SYMBOL_CASES, evaluate
                if name in SYMBOL_CASES:
                    report["deepresolve_symbol_benchmark"] = evaluate(
                        db, name=name, tenant=scan.owner_user_id, repository_url=repo_url,
                        revision=revision, scan_id=scan_id)
                    assert attempts == before, attempts
            if portfolio_target:
                # This exploratory corpus has no independent finding labels.
                # Publish only coverage and aggregate counts, not third-party issue details.
                report["scope"] = "PRODUCTION_SOURCE_COVERAGE_OBSERVATION"
                report["finding_count"] = len(findings)
                report["accuracy_measured"] = False
                report.pop("findings")
            output = Path(os.environ["REPOLENS_OFFLINE_REPORT_DIR"])
            output.mkdir(parents=True, exist_ok=True)
            (output / f"{name}.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
            assert scan.commit_hash == revision
            assert scan.status == "COMPLETED", metadata.get("error")
            assert (metadata.get("ai_cloud_budget") or {}).get("used_cloud_calls") == 0
            assert sum(attempts.values()) == 0, attempts
            assert all(is_canonical_confirmed_finding(f, expected_commit_sha=revision) for f in findings)
        finally:
            db.close()
    finally:
        for workspace in workspaces:
            shutil.rmtree(workspace, ignore_errors=True)
