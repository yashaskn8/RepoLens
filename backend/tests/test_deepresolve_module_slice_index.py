"""End-to-end recorded slice from passive Git bytes to the authenticated API."""
from types import SimpleNamespace
from uuid import uuid4
from unittest.mock import patch

from tests.test_persistent_intelligence import indexed_repository  # noqa: F401


def test_cross_module_slice_uses_sealed_git_and_canonical_artifact(
        indexed_repository, client, db_session, tmp_path, monkeypatch):
    from app.agent_runtime.deepresolve_source_proof import from_index
    from app.api.routes import deepresolve
    from app.artifacts.scan_provenance import (publish_repository_revision, publish_analysis_artifacts,
        publish_graph_artifacts, publish_finding_provenance)
    from app.artifacts.store import LocalArtifactStore
    from app.graph.builder import build_repository_graph
    from app.models.finding import FindingModel, EvidenceModel
    from app.models.scan import ScanModel
    from app.models.user import UserModel
    from app.schemas.evidence import Evidence
    from app.schemas.finding import Finding
    from app.services.finding_grounding import canonicalize_repository_evidences

    repo, git, _, factory = indexed_repository
    (repo / "entry.py").write_text("from helper import increment\ndef calculate(x):\n    return increment(x)\n",
                                   encoding="utf-8", newline="\n")
    (repo / "helper.py").write_text("def increment(x):\n    y = x + 1\n    return y\n",
                                    encoding="utf-8", newline="\n")
    git("add", ".")
    git("commit", "-qm", "Cross-module slice fixture")
    owner = db_session.query(UserModel).filter_by(email="default_test_user@example.com").one()
    index = factory(tenant=owner.id)
    try:
        manifest = index.build_manifest()
        rev, url, scan_id = index.commit_sha, index.repository_url, uuid4()
        evidences = canonicalize_repository_evidences(
            repo_dir=str(repo), commit_sha=rev, manifest=manifest,
            evidences=[Evidence(file_path="entry.py", start_line=3, end_line=3)])
        assert len(evidences) == 1
        # This controlled confirmed fixture is not a detector precision claim.
        finding = Finding(scan_id=scan_id, title="Navigation fixture", description="Controlled fixture",
                          severity="LOW", verification_verdict="CONFIRMED", evidences=evidences,
                          source_tool="fixture", detector_kind="fixture", detector_id="fixture")
        args = dict(tenant=owner.id, repository_url=url, revision=rev)
        proof = from_index(index, finding, **args)
        assert proof and proof.get("cross_module")
        expected_sites = proof["cross_module"]["sites"]
        assert {"file_path": "helper.py", "line": 2, "context": [["entry.py", 3, 11]]} in expected_sites

        # The current worktree must not affect the certificate for the sealed commit.
        (repo / "helper.py").write_text("def increment(x):\n    return 0\n", encoding="utf-8")
        assert from_index(index, finding, **args) == proof
        assert from_index(index, finding, **{**args, "tenant": "other"}) is None
        assert from_index(index, finding, **{**args, "revision": "b" * 40}) is None
        original = index.inventory.read_object
        helper_oid = index.file_entry("helper.py").object_id

        def corrupted(oid, *positional, **keywords):
            if oid == helper_oid:
                return b"def increment(x):\n    return 0\n"
            return original(oid, *positional, **keywords)

        with patch.object(index.inventory, "read_object", side_effect=corrupted):
            assert from_index(index, finding, **args) is None

        monkeypatch.setattr(deepresolve, "get_settings", lambda: SimpleNamespace(
            DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=False))
        monkeypatch.setattr("app.artifacts.service._configured_store", LocalArtifactStore(tmp_path / "slice-artifacts"))
        scan = ScanModel(id=str(scan_id), owner_user_id=owner.id, repository_url=url,
                         commit_hash=rev, status="COMPLETED")
        db_session.add(scan)
        db_session.flush()
        graph = build_repository_graph(manifest).to_domain_data()
        revision = publish_repository_revision(db_session, scan=scan, commit_sha=rev, resolved_branch="main")
        analysis = publish_analysis_artifacts(db_session, scan=scan, commit_sha=rev,
            revision_artifact_id=revision, scanner_summary=[], manifest_summary={})
        projection = publish_graph_artifacts(db_session, scan=scan, commit_sha=rev,
            revision_artifact_id=revision, analyzer_artifact_id=analysis["analyzer_run_artifact_id"], graph_data=graph)
        scan.model_metadata = {**analysis, **projection}
        provenance = publish_finding_provenance(db_session, scan=scan, commit_sha=rev,
            revision_artifact_id=revision, analyzer_artifact_id=analysis["analyzer_run_artifact_id"],
            finding=finding, deepresolve_source_proof=proof)
        model = FindingModel(id=str(finding.id), scan_id=scan.id, title=finding.title,
            description=finding.description, severity=finding.severity.value, verification_verdict="CONFIRMED",
            source_tool=finding.source_tool, detector_kind=finding.detector_kind, detector_id=finding.detector_id,
            model_metadata={"provenance": provenance})
        db_session.add(model)
        evidence = evidences[0]
        db_session.add(EvidenceModel(id=str(evidence.id), finding_id=model.id, file_path=evidence.file_path,
            start_line=evidence.start_line, end_line=evidence.end_line, code_snippet=evidence.code_snippet,
            context_notes=evidence.context_notes))
        db_session.flush()
        response = client.get(f"/api/v1/deepresolve/{model.id}")
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["root_cause"] is None and data["status"] == "UNKNOWN"
        assert data["cross_module_slice"]["sites"] == expected_sites
        assert data["cross_module_slice"]["ref"] == provenance["finding_artifact_id"] + ":source_proof"
    finally:
        index.close()
