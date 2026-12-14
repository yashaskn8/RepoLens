"""Opt-in ordinary scan of ONE pinned public revision. No case labels enter this process."""

import asyncio
import hashlib
import json
import os
import re
import subprocess
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from app.agents import verifier
from app.analysis import python_correctness
from app.api.routes.scans import execute_background_scan
from app.benchmarks.scale import _process_peak_rss_bytes
from app.core.config import get_settings
from app.embeddings.service import LocalEmbeddingService
from app.evaluation.execution import measure_engine
from app.indexing import embeddings
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.clone import acquisition_byte_limits, safe_git_environment
from app.ingestion.git_inventory import GitInventory
from app.ingestion.snapshot import RepositorySnapshotService
from app.llm.gateway import CapabilityAIGateway
from app.llm.router import LLMRouter
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from tests.conftest import TestingSessionLocal, setup_test_db  # noqa: F401
from tests.test_e2e_correctness_release_gate import e2e_client  # noqa: F401


def candidate():
    root = Path(__file__).resolve().parents[2]
    files = {
        f.relative_to(root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
        for f in sorted((root / "app").rglob("*.py"))
    }
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def inventory(root, revision, expected_tree):
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args], env=safe_git_environment(), timeout=60)

    assert git("rev-parse", "HEAD").decode().strip() == revision
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    assert tree == expected_tree
    raw = git("ls-tree", "-r", "-z", "HEAD")
    blobs = {}
    total = normalized = 0
    limit = acquisition_byte_limits(get_settings())[0]
    with closing(GitInventory(root)) as store:
        for entry in raw.rstrip(b"\0").split(b"\0"):
            header, name = entry.split(b"\t", 1)
            mode, kind, oid = header.decode().split()
            assert kind == "blob" and mode in {"100644", "100755"}
            path = name.decode("utf-8")
            location = Path(root) / path
            assert location.resolve().is_relative_to(Path(root).resolve()) and not location.is_symlink()
            canonical = store.read_verified_object(oid, kind=kind, max_bytes=limit)
            checksum = hashlib.sha256(canonical).hexdigest()
            disk = location.read_bytes()
            assert (
                match_attested_bytes(disk, expected_size=len(canonical), expected_sha256=checksum)
                == canonical
            )
            normalized += int(disk != canonical)
            blobs[path] = [oid, checksum]
            total += len(canonical)
    return {
        "tree": tree,
        "tree_listing_sha256": hashlib.sha256(raw).hexdigest(),
        "files": len(blobs),
        "python": sum(path.endswith(".py") for path in blobs),
        "bytes": total,
        "verified_blobs": blobs,
        "lossless_newline_conversions": normalized,
    }


def write_receipt(output, receipt):
    with Path(output).open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2, allow_nan=False)


@pytest.mark.asyncio
async def test_snapshot(request, tmp_path, monkeypatch):
    url, revision, tree, output = (
        os.environ["FUNCTIONAL_" + key] for key in ("URL", "COMMIT", "TREE", "RECEIPT")
    )
    assert re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+\.git", url)
    assert re.fullmatch("[a-f0-9]{40}", revision) and re.fullmatch("[a-f0-9]{40}", tree)
    settings = get_settings()
    assert settings.AI_EXECUTION_MODE == "DETERMINISTIC" and settings.SCANNER_OFFLINE
    assert not settings.LOCAL_LLM_ENABLED and not settings.LOCAL_EMBEDDING_ENABLED
    assert not settings.GITHUB_DELIVERY_ENABLED and not settings.GITHUB_PR_REVIEW_WRITE_ENABLED
    assert settings.ENVIRONMENT == "development"
    monkeypatch.setattr(settings, "EXECUTION_ROLE", "api")
    client = request.getfixturevalue("e2e_client")
    attempts, snapshots, proofs, validated = [], [], {}, []
    execution = measure_engine()
    before = candidate()
    assert before == execution["engine"]

    def stop(*args, **kwargs):
        attempts.append("inference")
        raise AssertionError("A model or embedding was requested")

    for owner, method in [
        (LLMRouter, "generate"),
        (CapabilityAIGateway, "generate"),
        (LocalEmbeddingService, "_ensure_loaded"),
        (embeddings.NvidiaEmbeddingAdapter, "embed"),
        (embeddings.HuggingFaceEmbeddingAdapter, "embed"),
        (embeddings.CohereEmbeddingAdapter, "embed"),
    ]:
        monkeypatch.setattr(owner, method, stop)

    materialize = RepositorySnapshotService.materialize_snapshot_from_metadata
    certify = python_correctness._certified
    attest = verifier._attest_python_contract

    def observe_snapshot(self, repository_url, commit_hash, **options):
        assert repository_url == url and commit_hash == revision
        root = materialize(self, repository_url=repository_url, commit_hash=commit_hash, **options)
        try:
            snapshots.append(inventory(root, revision, tree))
        except BaseException:
            self.release_snapshot(root)
            raise
        return root

    def observe_certificate(item, proof):
        result = certify(item, proof)
        proofs[result.raw_details["certificate_sha256"]] = proof
        return result

    def observe_attestation(finding, source, paths, **options):
        result = attest(finding, source, paths, **options)
        validated.append(
            {
                "detector": finding.detector_id,
                "path": source.file_path,
                "line": source.start_line,
                "selected_bytes_sha256": source.content_sha256,
                "accepted": result,
                "digest": (finding.scanner_observation or {}).get("certificate_sha256"),
            }
        )
        return result

    monkeypatch.setattr(RepositorySnapshotService, "materialize_snapshot_from_metadata", observe_snapshot)
    monkeypatch.setattr(python_correctness, "_certified", observe_certificate)
    monkeypatch.setattr(verifier, "_attest_python_contract", observe_attestation)
    started = time.perf_counter()
    # Use the existing exact-revision resume route. Only the queue transport and
    # session factory are replaced. Acquisition, worker, scanner and verifier run normally.
    with (
        patch("app.api.routes.scans.SessionLocal", side_effect=TestingSessionLocal),
        patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan"),
    ):
        created = client.post("/api/v1/scans", json={"repository_url": url})
        assert created.status_code == 202
        scan_id = created.json()["id"]
        with TestingSessionLocal() as db:
            job = db.get(ScanModel, scan_id)
            assert job.commit_hash in (None, "", "unknown")
            job.commit_hash = revision
            db.commit()
        await execute_background_scan(
            scan_id=scan_id, repo_url=url, branch=None, checkpoint_db_path=str(tmp_path / "checkpoint.sqlite")
        )
        with TestingSessionLocal() as db:
            scan = db.get(ScanModel, scan_id)
            findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
            meta = scan.model_metadata or {}
            receipt = {
                "schema": 3,
                "execution": execution,
                "repository": url,
                "revision": revision,
                "body_sha256": before,
                "mode": settings.AI_EXECUTION_MODE,
                "request_status": created.status_code,
                "scan_id": str(scan_id),
                "completed_revision": scan.commit_hash,
                "status": scan.status,
                "seconds": time.perf_counter() - started,
                "process_peak_rss": _process_peak_rss_bytes(),
                "inference_attempts": len(attempts),
                "snapshots": snapshots,
                "proofs": proofs,
                "attestation": validated,
                "coverage": {
                    k: meta.get(k)
                    for k in (
                        "index_coverage",
                        "graph_complete",
                        "candidate_selection_coverage",
                        "complete_scanner_observation",
                        "index_authority",
                    )
                },
                "findings": [
                    {
                        "tool": f.source_tool,
                        "rule": f.detector_id,
                        "category": f.category,
                        "verdict": f.verification_verdict,
                        "model": bool((f.model_metadata or {}).get("model_name")),
                        "sites": [[e.file_path, e.start_line, e.end_line] for e in f.evidences],
                    }
                    for f in findings
                ],
            }
            assert scan.status == "COMPLETED" and scan.commit_hash == revision
            assert snapshots and all(s["files"] and s["tree"] == tree for s in snapshots)
            assert not attempts and not any(f["model"] for f in receipt["findings"])
            assert before == candidate()
            assert execution == measure_engine(refresh=True)
            await asyncio.to_thread(write_receipt, output, receipt)
