"""Authenticated queued remediation lifecycle on a real local Git fixture.

No provider, repository code execution, or external Git network access.
Only repository acquisition is substituted; actual durable lease, result
publication, research, planning, patching and verification are exercised.
"""
import hashlib
from importlib.metadata import version
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from app.api.routes.scans import execute_background_scan
from app.core.config import get_settings
from app.execution.dispatcher import DurableWorkDispatcher
from app.ingestion.clone import safe_git_environment
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from app.models.patch import PatchModel
from tests.conftest import TestingSessionLocal
from tests.test_e2e_correctness_release_gate import e2e_client  # noqa: F401


@pytest.mark.skipif(not os.environ.get("REPOLENS_REMEDIATION_E2E"), reason="opt-in deterministic remediation release qualification")
@pytest.mark.asyncio
async def test_authenticated_deterministic_queued_remediation(tmp_path, monkeypatch, request):
    settings = get_settings()
    assert settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    assert not settings.LOCAL_LLM_ENABLED and not settings.LOCAL_EMBEDDING_ENABLED
    assert settings.SCANNER_OFFLINE
    monkeypatch.setattr(settings, "EXECUTION_ROLE", "api")
    client = request.getfixturevalue("e2e_client")
    from app.llm.router import LLMRouter
    from app.llm.gateway import CapabilityAIGateway
    from app.embeddings.service import LocalEmbeddingService

    attempts = []

    async def reject_inference(*args, **kwargs):
        attempts.append("inference")
        raise AssertionError("Model inference reached in deterministic remediation")

    def reject_embedding(*args, **kwargs):
        attempts.append("embedding")
        raise AssertionError("Embedding reached in deterministic remediation")

    monkeypatch.setattr(LLMRouter, "generate", reject_inference)
    monkeypatch.setattr(CapabilityAIGateway, "generate", reject_inference)
    monkeypatch.setattr(LocalEmbeddingService, "_ensure_loaded", reject_embedding)
    repo = tmp_path / "fixture"
    repo.mkdir()
    source = repo / "main.py"
    source.write_bytes(b"import asyncio\nimport time\n\nasync def run():\n    time.sleep(1)\n")
    # Keep the original undecorated service under test. A separate API
    # entry point calls it and supplies a real dependency for offline review.
    api = repo / "api.py"
    api.write_bytes(
        b"from fastapi import FastAPI\nfrom main import run\n\napp = FastAPI()\n\n"
        b"@app.get('/run')\nasync def handle_request():\n    await run()\n    return {'done': True}\n"
    )
    inventory = repo / "requirements.txt"
    inventory.write_text(f"fastapi=={version('fastapi')}\n", encoding="utf-8")
    schema = repo / "openapi.yaml"
    schema.write_bytes(b"openapi: 3.1.0\ncomponents:\n  schemas:\n    Credential:\n      properties:\n        credentialId: { type: [string, 'null'] }\n")
    mutable = repo / "mutable.py"
    mutable.write_bytes(b"def collect(items=[]):\n    items.append(1)\n    return items\n")
    tracked = (source, schema, mutable, inventory, api)
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked}
    env = safe_git_environment()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], env=env, text=True, timeout=30).strip()
    git("init", "--initial-branch=main")
    git("config", "user.name", "RepoLens fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("add", ".")
    git("commit", "-m", "Controlled passive fixture")
    revision = git("rev-parse", "HEAD")
    url = "https://github.com/repolens-benchmark/remediation-fixture.git"
    workspaces = []

    def local_snapshot(repository_url, commit_hash=revision, branch=None, **kwargs):
        assert repository_url == url
        assert commit_hash == revision
        dest = tempfile.mkdtemp(prefix="repolens-remediation-fixture-")
        workspaces.append(dest)
        subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "--no-local",
                        "--no-checkout", "--", str(repo), dest], env=env,
                       check=True, capture_output=True, timeout=60)
        subprocess.run(["git", "-C", dest, "-c", "core.autocrlf=false", "checkout",
                        "--detach", revision], env=env, check=True, capture_output=True, timeout=30)
        assert subprocess.check_output(["git", "-C", dest, "rev-parse", "HEAD"],
                                       env=env, text=True, timeout=15).strip() == revision
        return dest

    def acquire(repo_url, branch=None, **kwargs):
        return local_snapshot(repo_url, revision, branch), revision

    try:
        with patch("app.api.routes.scans.SessionLocal", side_effect=TestingSessionLocal), \
             patch("app.api.routes.scans.clone_repository", side_effect=acquire), \
             patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan", return_value=MagicMock()), \
             patch("app.ingestion.snapshot.RepositorySnapshotService.materialize_snapshot_from_metadata", side_effect=local_snapshot):
            created = client.post("/api/v1/scans", json={"repository_url": url})
            assert created.status_code == 202, created.text
            scan_id = created.json()["id"]
            await execute_background_scan(scan_id=scan_id, repo_url=url, branch=None,
                                          checkpoint_db_path=str(tmp_path / "checkpoint.sqlite"))
            with TestingSessionLocal() as db:
                scan = db.get(ScanModel, scan_id)
                assert scan.status == "COMPLETED" and scan.commit_hash == revision
                findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
                assert not any("credentialid" in str(f.detector_id or f.rule_id).lower() for f in findings)
                finding = next(f for f in findings if f.detector_id == "ASYNC_BLOCKING_CALL")
                assert finding.verification_verdict == "CONFIRMED"
                finding_id = finding.id
                mutable_finding = next(f for f in findings if f.detector_id == "MUTABLE_DEFAULT_MUTATION")
                assert mutable_finding.verification_verdict == "CONFIRMED"
                mutable_id = mutable_finding.id
            root = f"/api/v1/findings/{finding_id}"
            capability = client.get(root + "/remediation-capability")
            assert capability.status_code == 200, capability.text
            assert all(capability.json()[key] for key in ("research", "plan", "patch"))
            assert not capability.json()["revision"]

            results = {}
            for operation in ("research", "plan", "patch"):
                response = client.post(root + "/" + operation, headers={"Prefer": "respond-async"})
                assert response.status_code == 202, response.text
                job = response.json()["job_id"]
                repeated = client.post(root + "/" + operation, headers={"Prefer": "respond-async"})
                assert repeated.status_code == 202 and repeated.json()["job_id"] == job
                state = await DurableWorkDispatcher.execute_specific(job, session_factory=TestingSessionLocal)
                assert state["state"] == "SUCCEEDED", state
                status = client.get(f"/api/v1/jobs/{job}")
                assert status.status_code == 200 and status.json()["state"] == "SUCCEEDED"
                restored = client.get(f"/api/v1/jobs/{job}/result")
                assert restored.status_code == 200, restored.text
                result = restored.json()
                assert result["finding_id"] == finding_id
                results[operation] = result

            assert results["research"]["evidences"]
            assert results["plan"]["validation_report"]["is_valid"]
            proposal = results["patch"]["proposal"]
            assert proposal["finding_id"] == finding_id
            assert "+    await asyncio.sleep(1)" in proposal["unified_diff"]
            verification = results["patch"]["verification_result"]
            assert results["patch"]["machine_verdict"] == "NEEDS_REVIEW", [
                (check["check_name"], check["status"], check["details"])
                for check in verification["checks"] if not check["passed"]
            ]
            assert results["patch"]["verification_result"]["status"] in ("PASSED", "NEEDS_REVIEW")
            with TestingSessionLocal() as db:
                saved = db.get(PatchModel, proposal["id"])
                assert saved.status == "NEEDS_REVIEW"
                assert saved.approved_by is None
            restored_patch = client.get(f"/api/v1/patches/{proposal['id']}")
            assert restored_patch.status_code == 200
            assert restored_patch.json()["status"] == "NEEDS_REVIEW"
            # Actual authenticated revision of an independently scanned mutable-default finding.
            mutable_root = f"/api/v1/findings/{mutable_id}"
            mutable_capability = client.get(mutable_root + "/remediation-capability")
            assert mutable_capability.status_code == 200
            assert mutable_capability.json()["revision_command"] == "preserve-explicit-none"
            queued = client.post(mutable_root + "/patch", headers={"Prefer": "respond-async"})
            assert queued.status_code == 202, queued.text
            mutable_job = queued.json()["job_id"]
            state = await DurableWorkDispatcher.execute_specific(mutable_job, session_factory=TestingSessionLocal)
            assert state["state"] == "SUCCEEDED", state
            generated = client.get(f"/api/v1/jobs/{mutable_job}/result").json()
            parent_id = generated["proposal"]["id"]
            assert generated["machine_verdict"] == "NEEDS_REVIEW"
            revision_url = f"/api/v1/patches/{parent_id}/revise"
            denied = client.post(revision_url, json={"user_feedback": "arbitrary changes"})
            assert denied.status_code == 503, denied.text
            revised = client.post(revision_url, json={"user_feedback": "preserve-explicit-none"})
            assert revised.status_code == 200, revised.text
            child = revised.json()
            assert child["parent_patch_id"] == parent_id and child["revision_number"] == 1
            assert child["finding_id"] == mutable_id and child["scan_id"] == scan_id
            assert child["status"] == "NEEDS_REVIEW" and child["approved_by"] is None
            assert "_repolens_missing_default" in child["unified_diff"]
            repeat = client.post(revision_url, json={"user_feedback": "preserve-explicit-none"})
            assert repeat.status_code == 200 and repeat.json()["id"] == child["id"]
            assert client.post(f"/api/v1/patches/{child['id']}/revise",
                json={"user_feedback": "preserve-explicit-none"}).status_code == 400
            assert not attempts
            assert before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked}
            assert git("rev-parse", "HEAD") == revision
    finally:
        for workspace in workspaces:
            shutil.rmtree(workspace, ignore_errors=True)
