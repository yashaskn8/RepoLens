from types import SimpleNamespace
from uuid import uuid4

from app.api.routes import deepresolve


def test_preview_disabled_by_default(client, monkeypatch):
    monkeypatch.setattr(deepresolve, "get_settings",
                        lambda: SimpleNamespace(DEEPRESOLVE_PREVIEW_ENABLED=False, is_production=False))
    assert client.get(f"/api/v1/deepresolve/{uuid4()}").status_code == 404


def test_preview_cannot_enable_in_production(client, monkeypatch):
    monkeypatch.setattr(deepresolve, "get_settings",
                        lambda: SimpleNamespace(DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=True))
    assert client.get(f"/api/v1/deepresolve/{uuid4()}").status_code == 404


def test_preview_missing_or_unowned_finding(client, monkeypatch):
    monkeypatch.setattr(deepresolve, "get_settings",
                        lambda: SimpleNamespace(DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=False))
    assert client.get(f"/api/v1/deepresolve/{uuid4()}").status_code == 404


def test_preview_replays_real_parser_artifacts(client, db_session, tmp_path, monkeypatch):
    from app.agents.deterministic import contract_candidates
    from app.artifacts.scan_provenance import (publish_repository_revision, publish_analysis_artifacts,
        publish_graph_artifacts, publish_finding_provenance)
    from app.artifacts.store import LocalArtifactStore
    from app.graph.builder import build_repository_graph
    from app.ingestion.manifest import build_manifest
    from app.models.finding import FindingModel, EvidenceModel
    from app.models.scan import ScanModel
    from app.models.user import UserModel
    from app.schemas.enums import VerificationVerdict
    from app.services.finding_grounding import canonicalize_repository_evidences

    monkeypatch.setattr(deepresolve, "get_settings",
                        lambda: SimpleNamespace(DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=False))
    monkeypatch.setattr("app.artifacts.service._configured_store", LocalArtifactStore(tmp_path / "artifacts"))
    source = tmp_path / "repo"
    source.mkdir()
    (source / "client.ts").write_text("export async function getItems() {\n    return fetch('/items', { method: 'GET' });\n}\n", encoding="utf-8")
    (source / "routes.py").write_text("from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/items')\ndef items():\n    return []\n", encoding="utf-8")
    owner = db_session.query(UserModel).filter_by(email="default_test_user@example.com").one()
    scan_id = uuid4()
    rev = "a" * 40
    url = "https://github.com/example/deepresolve-test"
    scan = ScanModel(id=str(scan_id), owner_user_id=owner.id, repository_url=url, commit_hash=rev, status="COMPLETED")
    db_session.add(scan)
    db_session.flush()
    manifest = build_manifest(str(source), url, rev)
    graph = build_repository_graph(manifest).to_domain_data()
    findings = contract_candidates(graph.contract_report.matches, scan_id=scan_id)
    finding = next(f for f in findings if f.detector_id and f.detector_id.startswith("contract:"))
    finding.verification_verdict = VerificationVerdict.CONFIRMED
    finding.evidences = canonicalize_repository_evidences(repo_dir=str(source), commit_sha=rev,
        manifest=manifest, evidences=finding.evidences)
    assert len(finding.evidences) == 2
    revision = publish_repository_revision(db_session, scan=scan, commit_sha=rev, resolved_branch="main")
    analysis = publish_analysis_artifacts(db_session, scan=scan, commit_sha=rev,
        revision_artifact_id=revision, scanner_summary=[], manifest_summary={})
    projection = publish_graph_artifacts(db_session, scan=scan, commit_sha=rev,
        revision_artifact_id=revision, analyzer_artifact_id=analysis["analyzer_run_artifact_id"], graph_data=graph)
    scan.model_metadata = {**analysis, **projection}
    provenance = publish_finding_provenance(db_session, scan=scan, commit_sha=rev,
        revision_artifact_id=revision, analyzer_artifact_id=analysis["analyzer_run_artifact_id"], finding=finding)
    model = FindingModel(id=str(finding.id), scan_id=scan.id, title=finding.title,
        description=finding.description, severity=finding.severity.value, verification_verdict="CONFIRMED",
        source_tool=finding.source_tool, detector_id=finding.detector_id, detector_kind=finding.detector_kind,
        model_metadata={"provenance": provenance})
    db_session.add(model)
    for evidence in finding.evidences:
        db_session.add(EvidenceModel(id=str(evidence.id), finding_id=model.id, file_path=evidence.file_path,
            start_line=evidence.start_line, end_line=evidence.end_line, code_snippet=evidence.code_snippet,
            context_notes=evidence.context_notes))
    db_session.flush()

    # Fail on attempted inference rather than returning mock model responses.
    from app.llm.router import LLMRouter
    from app.llm.gateway import CapabilityAIGateway
    from app.embeddings.service import LocalEmbeddingService
    from app.embeddings.adapter import LocalEmbeddingAdapter
    from app.indexing.embeddings import NvidiaEmbeddingAdapter, HuggingFaceEmbeddingAdapter, CohereEmbeddingAdapter

    attempts = []

    def forbidden(*args, **kwargs):
        attempts.append("inference")
        raise AssertionError("DeepResolve must not attempt inference")

    for cls, method in ((LLMRouter, "generate"), (CapabilityAIGateway, "generate"),
                        (LocalEmbeddingService, "_ensure_loaded"),
                        (LocalEmbeddingAdapter, "embed"), (NvidiaEmbeddingAdapter, "embed"),
                        (HuggingFaceEmbeddingAdapter, "embed"), (CohereEmbeddingAdapter, "embed")):
        monkeypatch.setattr(cls, method, forbidden)

    result = client.get(f"/api/v1/deepresolve/{model.id}")
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "RECORDED_STATIC_MISMATCH"
    assert result.json()["revision"] == rev
    assert result.headers["cache-control"] == "private, no-store"
    repeated = client.get(f"/api/v1/deepresolve/{model.id}")
    assert repeated.status_code == 200
    assert repeated.json() == result.json()

    monkeypatch.setattr("app.services.repository_chat.get_settings",
                        lambda: SimpleNamespace(DEEPRESOLVE_PREVIEW_ENABLED=True, is_production=False))
    chats = "/api/v1/repository-chat/conversations"
    session = client.post(chats, json={"scan_id": str(scan_id), "revision": rev})
    assert session.status_code == 201
    turns = f"{chats}/{session.json()['id']}/turns"
    chat = client.post(turns, json={"request_id": str(uuid4()), "version": 0,
                                    "question": f"Explain finding {model.id}"})
    assert chat.status_code == 200, chat.text
    saved = chat.json()["turns"][0]["answer"]
    assert saved["status"] == "RECORDED"
    assert saved["markdown"] == result.json()["root_cause"]
    assert any(item["href"] == f"/deepresolve/evidence?findingId={model.id}" for item in saved["citations"])
    assert attempts == []
    # Tampering with the persisted evidence must not produce an explanation.
    evidence_row = db_session.query(EvidenceModel).filter_by(finding_id=model.id).first()
    evidence_row.code_snippet = "different"
    db_session.flush()
    assert client.get(f"/api/v1/deepresolve/{model.id}").status_code == 409
    chat = client.post(turns, json={"request_id": str(uuid4()), "version": 1,
                                    "question": "What evidence supports your conclusion?"})
    assert chat.status_code == 200
    assert chat.json()["turns"][-1]["answer"]["status"] == "UNKNOWN"
    assert all(item["snippet"] is None for item in chat.json()["turns"][-1]["answer"]["citations"])
    assert attempts == []
