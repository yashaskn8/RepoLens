"""Score pinned historical application fixes against the static causal engine."""

import argparse
import hashlib
import json
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401  Register the ORM models for the temporary catalog.
from app.indexing.persistent import PersistentIndex
from app.models.base import Base
from app.models.scan import ScanModel
from app.models.user import UserModel
from app.services.causal_investigation import investigate
from app.services.source_review import SourceTarget
from app.evaluation.execution import measure_engine

MANIFEST = Path(__file__).resolve().parents[2] / "evaluation_data" / "causal_history" / "v1.json"


def evaluate(object_repository: Path, manifest_path: Path = MANIFEST) -> dict:
    execution = measure_engine()
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    results = []
    safety_violations = []

    async def unexpected_inference(*args, **kwargs):
        safety_violations.append("INFERENCE_ENTRYPOINT_ATTEMPT")
        raise AssertionError("Historical qualification reached an inference entrypoint")

    with (
        patch("app.llm.gateway.CapabilityAIGateway.generate", unexpected_inference),
        patch("app.indexing.embeddings.NvidiaEmbeddingAdapter.embed", unexpected_inference),
        patch("app.indexing.embeddings.HuggingFaceEmbeddingAdapter.embed", unexpected_inference),
        patch("app.indexing.embeddings.CohereEmbeddingAdapter.embed", unexpected_inference),
    ):
        for case in manifest["cases"]:
            for variant in ("before", "fixed"):
                report, seconds = investigate_revision(
                    object_repository, manifest["repository"], case[variant], case["path"],
                )
                results.append(score_case(case, variant, report, seconds))

    before = [row for row in results if row["variant"] == "before"]
    fixed = [row for row in results if row["variant"] == "fixed"]
    true_positives = sum(bool(row["confirmed_match_count"]) for row in before)
    confirmed_claims = sum(row["static_confirmations"] for row in results)
    confirmed_correct = sum(row["confirmed_match_count"] for row in before)
    conditional_claims = sum(row["scoped_claims"] - row["static_confirmations"] for row in results)
    conditional_correct = sum(row["cause_match_count"] - row["confirmed_match_count"] for row in before)
    if execution != measure_engine() or manifest_path.read_bytes() != manifest_bytes:
        raise ValueError("Evaluation inputs changed while scoring")
    incomplete = sum(not r["observation_complete"] for r in results)
    unreviewed = sum(r["unreviewed_confirmations"] for r in results)
    duplicates = len(before) - len({r["id"] for r in before})
    complete = not (incomplete or unreviewed or duplicates)
    return {
        "execution": execution,
        "version": manifest["version"], "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "scope": manifest["scope"], "revisions": results,
        "metrics": {
            "true_positives": true_positives, "false_positives": confirmed_claims - confirmed_correct,
            "false_negatives": len(before) - true_positives,
            "true_negatives": sum(row["scoped_disproval"] for row in fixed),
            "abstentions": sum(row["scoped_claims"] == 0 and not row["scoped_disproval"] for row in results),
            "unreviewed_confirmations": unreviewed, "incomplete_observations": incomplete,
            "duplicate_cases": duplicates,
            "precision": confirmed_correct / confirmed_claims if confirmed_claims and complete else None,
            "recall": true_positives / len(before) if complete else None,
            "conditional_witnesses": conditional_claims,
            "matching_conditional_revisions": sum(row["cause_match_count"] > row["confirmed_match_count"] for row in before),
            "conditional_precision": conditional_correct / conditional_claims if conditional_claims and complete else None,
            "missed_by_both_evidence_tiers": sum(not row["cause_matched"] for row in before),
            "fixed_revision_false_confirmations": sum(row["static_confirmations"] for row in fixed),
            "responsible_function_and_line_accuracy": sum(row["located"] for row in before) / len(before),
            "causal_explanation_match_rate": sum(row["cause_matched"] for row in before) / len(before),
            "abstention_rate": sum(row["scoped_claims"] == 0 for row in results) / len(results),
            "investigation_coverage": sum(row["investigated_anchor"] for row in results) / len(results),
            "candidate_discovery_coverage": sum(row["investigated_anchor"] for row in results) / len(results),
            "semantic_analysis_coverage": sum(row["semantically_modeled"] for row in results) / len(results),
            "path_exploration_coverage": sum(row["path_explored"] for row in results) / len(results),
            "witness_replay_coverage": sum(row["witness_replayed"] for row in results) / len(results),
            "source_verification_coverage": sum(row["source_verified"] for row in results) / len(results),
            "hard_safety_violations": len(safety_violations),
            "verified_source_bytes": sum(row["bytes"] for row in results),
            "investigation_wall_seconds": round(sum(row["seconds"] for row in results), 3),
        },
    }


def investigate_revision(object_repository, repository_url, revision, path=None):
    with TemporaryDirectory(prefix="repolens-causal-benchmark-") as storage:
        database = (Path(storage) / "benchmark.db").as_posix()
        engine = create_engine(f"sqlite:///{database}")
        try:
            Base.metadata.create_all(engine)
            with Session(engine) as db:
                owner = UserModel(email="benchmark@example.com", password_hash="unused", is_active=False)
                db.add(owner)
                db.flush()
                scan = ScanModel(owner_user_id=owner.id, repository_url=repository_url,
                                 commit_hash=revision, status="COMPLETED")
                db.add(scan)
                db.flush()
                index = PersistentIndex(db, tenant_id=owner.id, repository_url=scan.repository_url,
                                        repo_dir=str(object_repository), commit_sha=scan.commit_hash)
                index.build_manifest()
                index.pin(scan.id)
                db.commit()

                @contextmanager
                def pinned_checkout(scan_id, db):
                    if scan_id != scan.id:
                        raise ValueError("Benchmark scan mismatch")
                    yield str(object_repository)

                snapshot = SimpleNamespace(snapshot_context=pinned_checkout)
                with patch("app.services.source_review.get_snapshot_service", return_value=snapshot):
                    started = perf_counter()
                    target = SourceTarget(path=path) if path is not None else None
                    report = investigate(db, scan, str(uuid4()), target)
                    return report, perf_counter() - started
        finally:
            engine.dispose()


def score_case(case, variant, report, seconds):
    if report.revision != case[variant]:
        raise ValueError("Historical revision mismatch")
    start, end = case[f"{variant}_lines"]
    claims = [item for item in report.hypotheses if item.state != "UNRESOLVED"]
    scoped = [item for item in claims if item.location.path == case["path"] and start <= item.location.start <= end]
    matching = [item for item in scoped if item.function == case["function"] and item.code == case["cause_code"]]
    assessment = [item for item in report.candidate_assessments if item.path == case["path"] and start <= item.line <= end]
    disprovals = [item for item in report.disprovals if item.code == case["cause_code"]
                  and item.location.path == case["path"] and item.location.symbol == case["function"]
                  and start <= item.location.start <= end]
    sources = [s for s in report.evidence if s.path == case["path"]]
    verified = len(sources) == 1 and 1 <= start <= end <= sources[0].end
    confirmed = [c for c in scoped if c.state == "VERIFIED_STATIC_DEFECT"]
    if any(not verified or c.location.sha256 != sources[0].sha256 or c.location.blob != sources[0].blob
           for c in confirmed):
        raise ValueError("Historical confirmation lacks source identity")
    coverage = report.coverage
    complete = (verified and bool(assessment or scoped or disprovals)
                and not (coverage.omitted_hypotheses or coverage.omitted_candidates or coverage.pending_files)
                and not any("BUDGET_EXHAUSTED" in item.stages for item in assessment))
    return {
        "observation_complete": complete,
        "unreviewed_confirmations": sum(c.state == "VERIFIED_STATIC_DEFECT" for c in claims) - len(confirmed),
        "source_sha256": sources[0].sha256 if verified else None,
        "source_blob": sources[0].blob if verified else None,
        "id": case["id"], "upstream": case["upstream"], "variant": variant, "revision": report.revision,
        "status": report.status, "scoped_claims": len(scoped), "other_claims_unscored": len(claims) - len(scoped),
        "located": any(item.function == case["function"] for item in scoped),
        "cause_matched": bool(matching), "cause_match_count": len(matching),
        "confirmed_match_count": sum(item.state == "VERIFIED_STATIC_DEFECT" for item in matching),
        "static_confirmations": sum(item.state == "VERIFIED_STATIC_DEFECT" for item in scoped),
        "source_verified": verified,
        "investigated_anchor": bool(assessment or scoped),
        "semantically_modeled": any("SEMANTICALLY_MODELED" in item.stages for item in assessment),
        "path_explored": any("PATH_EXPLORED" in item.stages for item in assessment),
        "witness_replayed": any("WITNESS_REPLAYED" in item.stages for item in assessment),
        "scoped_disproval": bool(disprovals and not scoped),
        "scoped_disprovals": [item.model_dump(mode="json") for item in disprovals],
        "scoped_witnesses": [{"state": item.state, "code": item.code, "condition": item.condition,
                              "location": item.location.model_dump(mode="json"), "witness": item.witness}
                             for item in scoped],
        "anchor_assessments": [item.model_dump(mode="json") for item in assessment],
        "bytes": report.coverage.analyzed_bytes, "seconds": round(seconds, 3),
        "engine_invocations": len(report.engines), "limitations": report.limitations,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object_repository", type=Path)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.object_repository.resolve(strict=True), args.manifest), indent=2))
