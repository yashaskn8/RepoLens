"""Local operator-only interface for the experimental adaptive core."""
import argparse
import json
from pathlib import Path

from app.adaptive.core import Example, Fact, LocalKnowledge, VOCABULARIES, VOCABULARY, extract_facts, fact_payload


def _read(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input budget exceeded")
    return data


def _snapshots(path):
    from app.ingestion.schemas import RepositoryManifest
    from app.adaptive.snapshot_holdout import MAX_SNAPSHOTS
    rows = json.loads(_read(path, 8 * 1024 * 1024))
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_SNAPSHOTS:
        raise ValueError("holdout snapshot budget exceeded")
    if any(not isinstance(row, dict) or set(row) != {"workspace", "manifest"} for row in rows):
        raise ValueError("invalid holdout snapshot descriptor")
    return [(row["workspace"], RepositoryManifest.model_validate(row["manifest"])) for row in rows]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True, type=Path)
    p.add_argument("--scope", required=True, help="Operator-selected SHA-256 scope identity")
    p.add_argument("--experiment", help="SHA-256 experiment identity in a persistent operator registry")
    sub = p.add_subparsers(dest="command", required=True)
    extract = sub.add_parser("extract")
    extract.add_argument("source")
    for name in ("repository", "revision", "path-digest", "expected-digest"):
        extract.add_argument("--" + name, required=True)
    extract.add_argument("--vocabulary", choices=sorted(VOCABULARIES), default=VOCABULARY)
    analyze = sub.add_parser("analyze-source")
    analyze.add_argument("source")
    for name in ("repository", "revision", "path-digest", "expected-digest"):
        analyze.add_argument("--" + name, required=True)
    analyze.add_argument("--version", type=int)
    analyze.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    manifest_scan = sub.add_parser("analyze-manifest")
    manifest_scan.add_argument("workspace")
    manifest_scan.add_argument("manifest")
    manifest_scan.add_argument("--version", type=int)
    manifest_scan.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    portfolio = sub.add_parser("analyze-portfolio")
    portfolio.add_argument("workspace")
    portfolio.add_argument("manifest")
    portfolio.add_argument("attestation")
    measure = sub.add_parser("measure-manifest-reuse")
    measure.add_argument("workspace")
    measure.add_argument("manifest")
    measure.add_argument("--version", type=int)
    measure.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    capture = sub.add_parser("capture-manifest")
    capture.add_argument("workspace")
    capture.add_argument("manifest")
    capture.add_argument("--version", type=int)
    capture.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    enroll = sub.add_parser("enroll-reviewers")
    enroll.add_argument("development_key")
    enroll.add_argument("validation_key")
    approver = sub.add_parser("enroll-approver")
    approver.add_argument("approval_key")
    approval = sub.add_parser("apply-approval")
    approval.add_argument("attestation")
    comparison = sub.add_parser("compare-qualified-candidate")
    comparison.add_argument("proposal")
    comparison.add_argument("qualification")
    custodian = sub.add_parser("enroll-holdout-custodian")
    custodian.add_argument("public_key")
    commit_final = sub.add_parser("commit-final-holdout")
    commit_final.add_argument("attestation")
    evaluate_final = sub.add_parser("evaluate-final-holdout")
    evaluate_final.add_argument("commitment")
    evaluate_final.add_argument("examples")
    evaluate_final.add_argument("--engine-revision", required=True)
    evaluate_final.add_argument("--snapshots", help="JSON array of local workspace and immutable manifest objects")
    snapshot_digest = sub.add_parser("snapshot-holdout-digest")
    snapshot_digest.add_argument("snapshots")
    read_final = sub.add_parser("read-final-holdout")
    read_final.add_argument("commitment")
    repair = sub.add_parser("propose-annotation-repair")
    repair.add_argument("source")
    repair.add_argument("fact")
    repair.add_argument("attestation")
    manifest_repair = sub.add_parser("propose-manifest-repair")
    manifest_repair.add_argument("workspace")
    manifest_repair.add_argument("manifest")
    manifest_repair.add_argument("fact")
    manifest_repair.add_argument("attestation")
    cycle = sub.add_parser("advance-learning-cycle")
    cycle.add_argument("owner_user_id")
    cycle.add_argument("--vocabulary", required=True, choices=sorted(VOCABULARIES))
    cycle.add_argument("--limit", type=int, default=8)
    sub.add_parser("authority-checkpoint")
    sub.add_parser("key-status")
    rotation = sub.add_parser("rotate-key")
    rotation.add_argument("attestation")
    revocation = sub.add_parser("revoke-policy")
    revocation.add_argument("attestation")
    review = sub.add_parser("record-review")
    review.add_argument("attestation")
    import_scan = sub.add_parser("import-scan")
    import_scan.add_argument("owner_user_id")
    import_scan.add_argument("scan_id")
    import_scan.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    import_batch = sub.add_parser("import-scan-batch")
    import_batch.add_argument("owner_user_id")
    import_batch.add_argument("--limit", type=int, default=8)
    import_batch.add_argument("--vocabulary", choices=sorted(VOCABULARIES))
    inherit = sub.add_parser("inherit")
    inherit.add_argument("previous_experiment")
    disable = sub.add_parser("disable")
    disable.add_argument("approval_digest")
    record = sub.add_parser("record")
    record.add_argument("example")
    sub.add_parser("propose")
    seal = sub.add_parser("seal")
    seal.add_argument("proposal")
    seal.add_argument("validation_digest")
    qualify = sub.add_parser("qualify")
    qualify.add_argument("proposal")
    activate = sub.add_parser("activate")
    activate.add_argument("proposal")
    activate.add_argument("qualification_digest")
    activate.add_argument("approval_digest")
    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("facts")
    evaluate.add_argument("--version", type=int)
    rollback = sub.add_parser("rollback")
    rollback.add_argument("version", type=int)
    rollback.add_argument("approval_digest")
    args = p.parse_args()
    if args.command == "extract":
        result = [fact_payload(f) for f in extract_facts(
            _read(args.source, 131072), repository=args.repository,
            revision=args.revision, path_digest=args.path_digest,
            expected_digest=args.expected_digest, vocabulary=args.vocabulary)]
    else:
        db = LocalKnowledge(args.db, args.scope, args.experiment)
        try:
            if args.command in {"analyze-manifest", "capture-manifest"}:
                from app.adaptive.repository import analyze_manifest
                from app.ingestion.schemas import RepositoryManifest
                manifest = RepositoryManifest.model_validate_json(_read(args.manifest, 8 * 1024 * 1024))
                if args.command == "capture-manifest":
                    result = db.capture_manifest(args.workspace, manifest, version=args.version, vocabulary=args.vocabulary)
                else:
                    result = analyze_manifest(db, args.workspace, manifest, version=args.version, vocabulary=args.vocabulary)
            elif args.command == "measure-manifest-reuse":
                from app.adaptive.repository import measure_manifest_reuse
                from app.ingestion.schemas import RepositoryManifest
                manifest = RepositoryManifest.model_validate_json(_read(args.manifest, 8 * 1024 * 1024))
                result = measure_manifest_reuse(db, args.workspace, manifest,
                    version=args.version, vocabulary=args.vocabulary)
            elif args.command == "analyze-portfolio":
                from app.adaptive.portfolio import analyze_portfolio
                from app.ingestion.schemas import RepositoryManifest
                manifest = RepositoryManifest.model_validate_json(_read(args.manifest, 8 * 1024 * 1024))
                with db.db:
                    db.db.execute("BEGIN")
                    result = analyze_portfolio(db, args.workspace, manifest,
                                               attestation=json.loads(_read(args.attestation, 4096)))
            elif args.command == "enroll-reviewers":
                db.enroll_reviewers(args.development_key, args.validation_key)
                result = {"enrolled": True}
            elif args.command == "enroll-approver":
                db.enroll_approver(args.approval_key)
                result = {"enrolled": True}
            elif args.command == "apply-approval":
                attestation = json.loads(_read(args.attestation, 4096))
                expected = {"action", "expected_version", "proposal", "qualification",
                            "target_version", "evidence", "signature"}
                if not isinstance(attestation, dict) or set(attestation) not in (expected, expected | {"epoch"}):
                    raise ValueError("invalid approval attestation fields")
                result = {"version": db.apply_approval(**attestation)}
            elif args.command == "compare-qualified-candidate":
                from app.adaptive.improvement import compare_qualified
                with db.db:
                    db.db.execute("BEGIN")
                    current = db._registry_version(None)
                    if current is None:
                        raise ValueError("active baseline version required")
                    db.verify_scan_version(current[0])
                    result = compare_qualified(db, scope=db.scope, proposal=args.proposal,
                        qualification=args.qualification, baseline_version=current[0])
            elif args.command == "enroll-holdout-custodian":
                from app.adaptive.holdout import enroll_custodian
                enroll_custodian(db, args.public_key)
                result = {"enrolled": True}
            elif args.command == "commit-final-holdout":
                from app.adaptive.holdout import commit_holdout
                attestation = json.loads(_read(args.attestation, 4096))
                expected = {"version", "proposal", "corpus", "engine_revision", "custody_evidence", "signature"}
                if not isinstance(attestation, dict) or set(attestation) not in (expected, expected | {"snapshot_digest"}):
                    raise ValueError("invalid final holdout attestation fields")
                result = {"commitment": commit_holdout(db, **attestation)}
            elif args.command == "evaluate-final-holdout":
                from app.adaptive.holdout import evaluate_holdout
                from app.adaptive.core import MAX_EXAMPLES
                rows = json.loads(_read(args.examples, 1024 * 1024))
                if not isinstance(rows, list) or len(rows) > MAX_EXAMPLES:
                    raise ValueError("final holdout example budget")
                examples = [Example(Fact(**item["fact"]), item["label"], item["review_digest"],
                            item["partition"]) for item in rows]
                result = evaluate_holdout(db, args.commitment, examples, engine_revision=args.engine_revision,
                    snapshots=_snapshots(args.snapshots) if args.snapshots else None)
            elif args.command == "snapshot-holdout-digest":
                from app.adaptive.snapshot_holdout import manifest_commitment
                result = {"snapshot_digest": manifest_commitment([manifest for _, manifest in _snapshots(args.snapshots)])}
            elif args.command == "read-final-holdout":
                from app.adaptive.holdout import read_holdout
                result = read_holdout(db, args.commitment)
            elif args.command in {"propose-annotation-repair", "propose-manifest-repair"}:
                from app.adaptive.remediation import propose_annotation_repair, propose_manifest_repair
                fact = Fact(**json.loads(_read(args.fact, 8192)))
                attestation = json.loads(_read(args.attestation, 4096))
                expected = {"version", "proposal", "intended_type", "evidence", "signature"}
                if not isinstance(attestation, dict) or set(attestation) not in (expected, expected | {"epoch"}):
                    raise ValueError("invalid remediation attestation fields")
                if args.command == "propose-manifest-repair":
                    from app.ingestion.schemas import RepositoryManifest
                    manifest = RepositoryManifest.model_validate_json(_read(args.manifest, 8 * 1024 * 1024))
                    result = propose_manifest_repair(db, args.workspace, manifest, fact, **attestation)
                else:
                    result = propose_annotation_repair(db, _read(args.source, 131072), fact, **attestation)
            elif args.command == "advance-learning-cycle":
                from app.adaptive.cycle import advance_learning_cycle
                from app.core.database import SessionLocal
                with SessionLocal() as session:
                    result = advance_learning_cycle(db, session, owner_user_id=args.owner_user_id,
                        vocabulary=args.vocabulary, limit=args.limit)
            elif args.command == "authority-checkpoint":
                from app.adaptive.checkpoint import authority_checkpoint
                with db.db:
                    db.db.execute("BEGIN")
                    result = authority_checkpoint(db)
            elif args.command == "key-status":
                result = db.key_status()
            elif args.command == "rotate-key":
                attestation = json.loads(_read(args.attestation, 4096))
                if not isinstance(attestation, dict) or set(attestation) != {"expected_epoch", "role", "replacement", "evidence", "signatures"}:
                    raise ValueError("invalid rotation attestation fields")
                result = db.rotate_key(**attestation)
            elif args.command == "revoke-policy":
                attestation = json.loads(_read(args.attestation, 4096))
                expected = {"expected_version", "evidence", "signatures"}
                if not isinstance(attestation, dict) or set(attestation) not in (expected, expected | {"epoch"}):
                    raise ValueError("invalid revocation attestation fields")
                result = {"revocation": db.revoke_policy(**attestation)}
            elif args.command == "record-review":
                attestation = json.loads(_read(args.attestation, 4096))
                expected = {"report", "fact", "label", "partition", "evidence", "signature"}
                allowed = (expected, expected | {"epoch"}, expected | {"outcome"}, expected | {"epoch", "outcome"})
                if not isinstance(attestation, dict) or set(attestation) not in allowed:
                    raise ValueError("invalid review attestation fields")
                result = {"review_digest": db.record_review(**attestation)}
            elif args.command == "analyze-source":
                pinned = db.evaluate([], args.version)
                active_vocabulary = db.version_vocabulary(pinned["version"])
                vocabulary = args.vocabulary or active_vocabulary or VOCABULARY
                if active_vocabulary is not None and active_vocabulary != vocabulary:
                    raise ValueError("active rule vocabulary mismatch")
                facts = extract_facts(_read(args.source, 131072), repository=args.repository,
                    revision=args.revision, path_digest=args.path_digest, expected_digest=args.expected_digest,
                    vocabulary=vocabulary)
                result = {**(db.evaluate(facts, pinned["version"]) if pinned["version"] is not None else pinned), "source_digest": args.expected_digest,
                          "repository": args.repository, "revision": args.revision,
                          "path_digest": args.path_digest, "fact_count": len(facts)}
            elif args.command in {"import-scan", "import-scan-batch"}:
                from app.adaptive.scan_experience import import_completed_scan, import_completed_batch
                from app.core.database import SessionLocal
                with SessionLocal() as session:
                    if args.command == "import-scan":
                        result = import_completed_scan(db, session, owner_user_id=args.owner_user_id,
                                                       scan_id=args.scan_id, expected_vocabulary=args.vocabulary)
                    else:
                        result = import_completed_batch(db, session, owner_user_id=args.owner_user_id,
                                                        limit=args.limit, vocabulary=args.vocabulary)
            elif args.command == "inherit":
                result = {"inherited": db.inherit_development(args.previous_experiment)}
            elif args.command == "disable":
                result = {"version": db.disable(args.approval_digest)}
            elif args.command == "record":
                data = json.loads(_read(args.example, 4096))
                db.record(Example(Fact(**data["fact"]), data["label"], data["review_digest"], data["partition"]))
                result = {"recorded": True}
            elif args.command == "propose":
                result = {"proposal": db.propose()}
            elif args.command == "seal":
                db.seal_validation(args.proposal, args.validation_digest)
                result = {"sealed": True}
            elif args.command == "qualify":
                result = db.validate(args.proposal)
            elif args.command == "activate":
                result = {"version": db.activate(args.proposal, args.qualification_digest, args.approval_digest)}
            elif args.command == "rollback":
                result = {"version": db.rollback(args.version, args.approval_digest)}
            else:
                data = json.loads(_read(args.facts, 131072))
                if not isinstance(data, list) or len(data) > 128:
                    raise ValueError("fact budget exceeded")
                result = db.evaluate([Fact(**f) for f in data], args.version)
        finally:
            db.close()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
