from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import app
from app.models.change_analysis import ChangeAnalysisModel
from app.models.scan import ScanModel
from app.services.repository_chat import route_question


URL = "/api/v1/repository-chat/conversations"
REV = "a" * 40


def saved_scan(client, db_session, **values):
    user_id = client.get("/api/v1/auth/me").json()["id"]
    scan = ScanModel(**{"repository_url": "https://github.com/example/catalogue-fixture", "branch": "main",
                        "commit_hash": REV, "owner_user_id": user_id, "status": "COMPLETED",
                        "model_metadata": {"graph_coverage": {"total_nodes": 7, "total_edges": 5}}, **values})
    db_session.add(scan)
    db_session.commit()
    return scan.id


def test_source_review_job_is_shared_with_the_conversation(client, db_session, monkeypatch):
    from app.core.config import get_settings
    from app.execution.dispatcher import DurableWorkDispatcher

    monkeypatch.setattr(get_settings(), "DEEPRESOLVE_PREVIEW_ENABLED", True)
    monkeypatch.setattr(DurableWorkDispatcher, "nudge", lambda: None)
    scan_id = saved_scan(client, db_session)
    chat = client.post(URL, json={"scan_id": scan_id, "revision": REV}).json()
    href = f"{URL}/{chat['id']}"
    create = client.post(href + "/source-reviews", json={"symbol": "calculate_total"})
    assert create.status_code == 202, create.text
    job = create.json()["job_id"]
    turn = client.post(href + "/turns", json={"request_id": str(uuid4()), "version": 0,
                        "question": "Verify source `calculate_total`"})
    assert turn.status_code == 200, turn.text
    assert turn.json()["turns"][0]["answer"]["source_review_job_id"] == job
    status = client.get(f"/api/v1/jobs/{job}")
    assert status.status_code == 200
    assert status.json()["work_kind"] == "SOURCE_REVIEW"
    assert client.post(f"/api/v1/jobs/{job}/cancel").json()["state"] == "CANCELLED"
    retry = client.post(href + "/turns", json={"request_id": str(uuid4()), "version": 1,
                        "question": "Verify source `calculate_total`", "replace_turn": turn.json()["turns"][0]["id"]})
    assert retry.status_code == 200
    assert retry.json()["turns"][0]["answer"]["source_review_job_id"] != job
    assert client.delete(href).status_code == 204
    assert client.get(f"/api/v1/jobs/{job}").status_code == 404


def test_routes_explicit_subjects_and_followups():
    first = route_question("Which modules depend on `calculate_total`?", {})
    assert first == {"intent": "dependency", "anchor": "calculate_total", "finding_id": ""}
    assert route_question("What about the call sites?", first) == first
    assert route_question("Which modules depend on it?", first) == first
    assert route_question("Which file is responsible?", first) == first
    assert route_question("What changed in the latest commit?", first)["intent"] == "change"
    assert route_question("What could break if I modify this file?", first)["anchor"] == "calculate_total"
    assert route_question("Why is the transaction failing?", {})["intent"] == "finding"
    assert route_question("Tell me a joke.", {})["intent"] == "unknown"


def test_critical_review_uses_scan_coverage_instead_of_repository_name_retrieval(client, db_session, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "DEEPRESOLVE_PREVIEW_ENABLED", False)
    scan_id = saved_scan(client, db_session, model_metadata={
        "index_coverage": {"indexed_files": 12, "discovered_files": 18},
        "analysis_scope": {"files_processed": 9, "truncated": True},
        "graph_coverage": {"complete": False},
        "verification_summary": {"canonical_confirmed_findings": 0, "excluded_noncanonical_findings": 3},
        "scanner_coverage": [{"tool": "example", "status": "INVALID_OUTPUT"}],
        "coverage_artifact_id": "recorded-coverage",
    })
    chat = client.post(URL, json={"scan_id": scan_id, "revision": REV}).json()
    href = f"{URL}/{chat['id']}/turns"
    questions = [
        "Investigate ExampleRepo and identify a critical application error, if one exists.",
        "Why does this error occur?", "Which function is directly responsible?",
        "What other modules are affected?", "Can you independently verify your conclusion?",
        "What is the correct approach to fixing it?", "Are there competing explanations?",
    ]
    titles = []
    for version, question in enumerate(questions):
        response = client.post(href, json={"request_id": str(uuid4()), "version": version, "question": question})
        assert response.status_code == 200
        result = response.json()["turns"][-1]["answer"]
        assert result["status"] == "UNKNOWN"
        assert all(item["path"] is None for item in result["citations"])
        assert result["citations"][0]["ref"] == "recorded-coverage"
        titles.append(result["title"])
    assert len(set(titles)) == len(questions)


def test_persistent_revision_pinned_conversation(client, db_session):
    scan = saved_scan(client, db_session)
    created = client.post(URL, json={"scan_id": scan, "revision": REV})
    assert created.status_code == 201
    chat = created.json()
    href = f"{URL}/{chat['id']}"
    request_id = str(uuid4())
    prompt = {"request_id": request_id, "version": 0, "question": "Explain the architecture."}
    result = client.post(href + "/turns", json=prompt)
    assert result.status_code == 200
    answer = result.json()["turns"][0]["answer"]
    assert answer["status"] == "RECORDED"
    assert "7 nodes and 5 relationships" in answer["markdown"]
    assert answer["citations"][-1]["href"] == "/scans/" + scan
    assert client.get(href).json() == result.json()
    assert client.get(href).headers["cache-control"] == "private, no-store"
    assert client.post(href + "/turns", json=prompt).json() == result.json()
    assert client.post(href + "/turns", json={**prompt, "request_id": str(uuid4())}).status_code == 409
    second = client.post(href + "/turns", json={"request_id": str(uuid4()), "version": 1, "question": "What evidence supports your conclusion?"}).json()
    assert len(second["turns"]) == 2
    latest = second["turns"][-1]
    assert latest["answer"]["title"] == "Repository architecture"
    regenerated = client.post(href + "/turns", json={"request_id": str(uuid4()), "version": 2,
                               "question": "Do not substitute this question", "replace_turn": latest["id"]})
    assert regenerated.status_code == 200
    assert [turn["question"] for turn in regenerated.json()["turns"]] == [prompt["question"], latest["question"]]
    assert client.patch(href, json={"title": "Architecture review"}).json()["title"] == "Architecture review"
    assert client.get(URL).json()[0]["title"] == "Architecture review"
    assert client.delete(href).status_code == 204
    assert client.get(href).status_code == 404


def test_owner_revision_and_csrf_boundaries(client, db_session):
    scan = saved_scan(client, db_session)
    assert client.post(URL, json={"scan_id": scan, "revision": "b" * 40}).status_code == 409
    chat = client.post(URL, json={"scan_id": scan, "revision": REV}).json()
    href = f"{URL}/{chat['id']}"
    with TestClient(app) as other:
        assert other.get(href).status_code == 401
        credentials = {"email": "chat-other@example.com", "password": "ExampleChatPassword1!"}
        assert other.post("/api/v1/auth/register", json=credentials).status_code == 201
        assert other.post("/api/v1/auth/login", json=credentials).status_code == 200
        other.headers["X-CSRF-Token"] = other.cookies.get("repolens_csrf")
        assert other.get(URL).json() == []
        assert other.get(href).status_code == 404
        assert other.delete(href).status_code == 404
        assert other.post(URL, json={"scan_id": scan, "revision": REV}).status_code == 404
    original = client.headers.pop("X-CSRF-Token")
    try:
        assert client.patch(href, json={"title": "Blocked rename"}).status_code == 403
    finally:
        client.headers["X-CSRF-Token"] = original
    row = db_session.get(ScanModel, scan)
    row.commit_hash = "c" * 40
    db_session.commit()
    assert client.get(URL).json() == []
    assert client.get(href).status_code == 404


def test_change_and_chainbrain_retain_their_evidence_labels(client, db_session):
    scan_id = saved_scan(client, db_session, model_metadata={"supply_chain": {"signals": [
        {"title": "Package policy signal", "file_path": "pyproject.toml", "line_number": 9, "rule_id": "CB-TEST"}
    ]}})
    scan = db_session.get(ScanModel, scan_id)
    base = "b" * 40
    comparison = ChangeAnalysisModel(owner_user_id=scan.owner_user_id, repository_owner="example",
        repository_name="catalogue-fixture", repository_url=scan.repository_url, base_commit_sha=base,
        head_commit_sha=REV, status="COMPLETED", changed_files_count=1, changed_symbols_count=2,
        model_metadata={"diff_result": {"base_commit_sha": base, "head_commit_sha": REV,
            "repository_url": scan.repository_url, "changed_files": [{"file_path": "catalogue.py",
                "changed_line_ranges": [[6, 9]], "change_type": "MODIFIED"}]}})
    db_session.add(comparison)
    db_session.commit()
    chat = client.post(URL, json={"scan_id": scan_id, "revision": REV}).json()
    href = f"{URL}/{chat['id']}/turns"
    changes = client.post(href, json={"request_id": str(uuid4()), "version": 0, "question": "What changed in this commit?"})
    assert changes.status_code == 200
    citation = changes.json()["turns"][-1]["answer"]["citations"][0]
    assert (citation["path"], citation["start"], citation["end"]) == ("catalogue.py", 6, 9)
    hypotheses = client.post(href, json={"request_id": str(uuid4()), "version": 1, "question": "Summarize ChainBrain signals"})
    assert hypotheses.status_code == 200
    saved = hypotheses.json()["turns"][-1]["answer"]
    assert saved["status"] == "HYPOTHESIS"
    assert saved["citations"][0]["ref"] == "CB-TEST"


def test_ranked_scan_findings_uses_finding_model_mitigation_guidance(client, db_session):
    from app.api.routes.repository_chat import _ranked_scan_findings
    from app.models.finding import EvidenceModel, FindingModel
    from app.models.scan import ScanModel

    scan_id = saved_scan(client, db_session)
    scan = db_session.get(ScanModel, scan_id)
    finding = FindingModel(
        scan_id=scan.id,
        title="Resource Double Close: _run",
        description="Double close of OS descriptor.",
        severity="HIGH",
        rule_id="python.semantic.resource_double_close",
        source_tool="repolens-core",
        mitigation_guidance="Do not call os.close(fd) after os.fdopen(fd) takes ownership.",
        verification_verdict="CONFIRMED",
    )
    db_session.add(finding)
    db_session.flush()
    db_session.add(EvidenceModel(finding_id=finding.id, file_path="cli.py", start_line=105, end_line=105))
    db_session.commit()

    ranked = _ranked_scan_findings(db_session, scan)
    assert len(ranked) == 1
    assert ranked[0]["mitigation"] == "Do not call os.close(fd) after os.fdopen(fd) takes ownership."
    assert ranked[0]["evidences"][0]["file_path"] == "cli.py"
