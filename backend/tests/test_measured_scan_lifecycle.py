"""Opt-in cold, unchanged warm, and incremental authenticated scan measurement.

Uses the real local analysis and result-persistence pipeline. Only acquisition
and dispatch are replaced with a controlled local fixture. Never executes
fixture source. Results are timings and observed coverage, not accuracy labels.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import event

from app.api.routes.scans import execute_background_scan
from app.benchmarks.scale import generate_passive_repository, _process_peak_rss_bytes
from app.core.config import get_settings
from app.ingestion.clone import safe_git_environment
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from app.services.finding_grounding import is_canonical_confirmed_finding
from tests.conftest import TestingSessionLocal, engine
from tests.test_e2e_correctness_release_gate import e2e_client  # noqa: F401


@pytest.mark.skipif(not os.environ.get("REPOLENS_LATENCY_REPORT"), reason="opt-in measured scan benchmark")
@pytest.mark.asyncio
async def test_cold_warm_incremental_scan_profile(e2e_client, tmp_path, monkeypatch):
    settings = get_settings()
    assert settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    assert not settings.LOCAL_LLM_ENABLED and not settings.LOCAL_EMBEDDING_ENABLED
    assert settings.SCANNER_OFFLINE
    assert not any(getattr(settings, key) for key in (
        "GEMINI_API_KEY", "NVIDIA_API_KEY", "GROQ_API_KEY", "HUGGINGFACE_API_KEY",
        "CLOUDFLARE_API_TOKEN", "MISTRAL_API_KEY", "OPENROUTER_API_KEY", "COHERE_API_KEY",
    ))
    from app.llm.router import LLMRouter
    from app.llm.gateway import CapabilityAIGateway
    from app.embeddings.service import LocalEmbeddingService
    inference_attempts = []

    async def reject_inference(*args, **kwargs):
        inference_attempts.append("model")
        raise AssertionError("Inference entrypoint reached in deterministic scan")

    def reject_embedding(*args, **kwargs):
        inference_attempts.append("embedding")
        raise AssertionError("Embedding entrypoint reached in deterministic scan")

    monkeypatch.setattr(LLMRouter, "generate", reject_inference)
    monkeypatch.setattr(CapabilityAIGateway, "generate", reject_inference)
    monkeypatch.setattr(LocalEmbeddingService, "_ensure_loaded", reject_embedding)
    source = tmp_path / "fixture.git"
    fixture_files = int(os.environ.get("REPOLENS_LATENCY_FILES", "48"))
    assert 48 <= fixture_files <= 2048, "Scan measurement fixture exceeds the qualification bounds"
    base, changed, shape = generate_passive_repository(source, fixture_files, symbols_per_file=2)
    url = "https://github.com/repolens-benchmark/passive-fixture.git"
    git_env = safe_git_environment()
    report = {"scope": "authenticated API submission through persisted local deterministic results",
              "fixture_shape": shape, "acquisition": "local Git fixture", "dispatch": "in-process",
              "database": "test in-memory SQLite", "network_scanner_policy": "offline",
              "browser_latency_measured": False, "repository_wide_accuracy_measured": False,
              "runs": []}
    queries = 0

    def count(*_args):
        nonlocal queries
        queries += 1

    event.listen(engine, "before_cursor_execute", count)
    try:
        for label, revision, parallel in (("cold", base, False), ("warm", base, False),
                                          ("incremental", changed, False), ("warm_parallel", changed, True)):
            monkeypatch.setattr(settings, "ANALYSIS_PARALLEL_PASSIVE_CHECKS", parallel)
            workspaces = []

            def acquire(repo_url, branch=None, **kwargs):
                assert repo_url == url
                dest = tempfile.mkdtemp(prefix="repolens-latency-fixture-")
                workspaces.append(dest)
                subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "--no-local",
                                "--no-checkout", "--", str(source), dest], env=git_env,
                               check=True, capture_output=True, timeout=60)
                subprocess.run(["git", "-C", dest, "-c", "core.autocrlf=false", "checkout",
                                "--detach", revision], env=git_env, check=True, capture_output=True, timeout=30)
                actual = subprocess.check_output(["git", "-C", dest, "rev-parse", "HEAD"],
                                                 env=git_env, text=True, timeout=15).strip()
                assert actual == revision
                return dest, actual

            queries = 0
            started = time.perf_counter()
            cpu = time.process_time()
            try:
                with patch("app.api.routes.scans.SessionLocal", side_effect=TestingSessionLocal), \
                     patch("app.api.routes.scans.clone_repository", side_effect=acquire), \
                     patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan", return_value=MagicMock()):
                    created = e2e_client.post("/api/v1/scans", json={"repository_url": url})
                    assert created.status_code == 202, created.text
                    scan_id = created.json()["id"]
                    await execute_background_scan(scan_id=scan_id, repo_url=url, branch=None,
                                                  checkpoint_db_path=str(tmp_path / (label + ".sqlite")))
                response = e2e_client.get(f"/api/v1/scans/{scan_id}/findings")
                assert response.status_code == 200
                elapsed = time.perf_counter() - started
                used_cpu = time.process_time() - cpu
                sql_count = queries
                with TestingSessionLocal() as db:
                    scan = db.get(ScanModel, scan_id)
                    metadata = scan.model_metadata or {}
                    findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
                    canonical = all(is_canonical_confirmed_finding(item, expected_commit_sha=revision) for item in findings)
                    signature = sorted((item.title, item.severity, item.detector_id or "",
                                         sorted((e.file_path, e.start_line or 0, e.end_line or 0) for e in item.evidences))
                                        for item in findings)
                    record = {"phase": label, "commit": scan.commit_hash, "status": scan.status,
                              "workflow_status": metadata.get("workflow_completion_status"),
                              "wall_seconds": elapsed, "process_cpu_seconds": used_cpu,
                              "sql_statements": sql_count, "process_peak_rss_bytes": _process_peak_rss_bytes(),
                              "index_coverage": metadata.get("index_coverage"),
                              "analysis_scope": metadata.get("analysis_scope"),
                              "scanner_coverage": metadata.get("scanner_coverage"),
                              "verification_summary": metadata.get("verification_summary"),
                              "unresolved_count": (metadata.get("unresolved_verification") or {}).get("count"),
                              "finding_count": len(findings),
                              "finding_signature_sha256": hashlib.sha256(json.dumps(signature).encode()).hexdigest(),
                              "canonical_evidence": canonical,
                              "observed_inference_entrypoint_attempts": len(inference_attempts),
                              "deterministic_agent_report": metadata.get("deterministic_agent_report"),
                              "parallel_passive_checks": parallel}
                    report["runs"].append(record)
                    target = Path(os.environ["REPOLENS_LATENCY_REPORT"])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
                    assert scan.commit_hash == revision and scan.status == "COMPLETED"
                    assert canonical
                    # A zero-finding result must not pass as a valid latency sample.
                    assert any(item.detector_id == "ASYNC_BLOCKING_CALL"
                               or item.rule_id == "ASYNC_BLOCKING_CALL" for item in findings)
                    assert not inference_attempts
                    assert metadata.get("deterministic_agent_report", {}).get("model_execution_records") == 0
                    assert (metadata.get("ai_cloud_budget") or {}).get("used_cloud_calls") == 0
            finally:
                for workspace in workspaces:
                    shutil.rmtree(workspace, ignore_errors=True)
        assert report["runs"][0]["finding_signature_sha256"] == report["runs"][1]["finding_signature_sha256"]
        assert report["runs"][2]["finding_signature_sha256"] == report["runs"][3]["finding_signature_sha256"]
    finally:
        event.remove(engine, "before_cursor_execute", count)
