import hashlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4
import pytest
from sqlalchemy import event

from app.models.finding import EvidenceModel, FindingModel
from app.models.scan import ScanModel
from app.models.workflow_event import WorkflowEventModel
from app.execution.dispatcher import DomainWorkFailed, DurableWorkDispatcher
from app.execution.types import FailureCode, WorkKind
from app.schemas.enums import FindingStatus, ScanStatus, Severity, VerificationVerdict
from app.services.finding_grounding import build_grounding_context_notes


def test_post_scans_valid_url_accepted(client, db_session):
    """POST /api/v1/scans with valid GitHub URL returns 202 Accepted and creates Scan."""
    with patch("app.api.routes.scans.execute_background_scan", new_callable=AsyncMock) as mock_bg:
        response = client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/fastapi/fastapi", "branch": "main"},
        )

    assert response.status_code == 202
    data = response.json()
    assert "id" in data
    assert data["repository_url"] == "https://github.com/fastapi/fastapi.git"
    assert data["status"] == "PENDING"

    # Verify scan exists in database
    db_scan = db_session.query(ScanModel).filter(ScanModel.id == data["id"]).first()
    assert db_scan is not None
    assert db_scan.status == ScanStatus.PENDING.value


def test_post_scans_invalid_url_rejected(client):
    """POST /api/v1/scans with invalid/malicious URL returns 400 Bad Request."""
    invalid_payloads = [
        {"repository_url": "http://insecure-site.com/repo"},
        {"repository_url": "https://gitlab.com/owner/repo"},
        {"repository_url": "https://github.com/owner/repo; rm -rf /"},
        {"repository_url": ""},
    ]

    for p in invalid_payloads:
        response = client.post("/api/v1/scans", json=p)
        assert response.status_code in (400, 422)


def test_post_scans_rejects_unmigrated_analysis_storage(client, db_session):
    """A connected but stale database must fail before quota or work is created."""
    scan_count_before = db_session.query(ScanModel).count()
    with patch(
        "app.api.routes.scans.missing_scan_storage_tables",
        return_value=frozenset({"index_snapshots"}),
    ):
        response = client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/fastapi/fastapi"},
        )

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["error_code"] == "DATABASE_MIGRATION_REQUIRED"
    assert "migrations" in detail["message"].lower()
    assert db_session.query(ScanModel).count() == scan_count_before


def test_scan_result_preserves_non_retryable_domain_failure(db_session, monkeypatch):
    scan = ScanModel(
        id=str(uuid4()),
        repository_url="https://github.com/org/repo.git",
        status=ScanStatus.FAILED.value,
        model_metadata={
            "failure_code": FailureCode.INTERNAL_INVARIANT_VIOLATION.value,
            "failure_message": "Repository analysis storage is not ready.",
        },
    )
    db_session.add(scan)
    db_session.commit()
    session_factory = db_session.__class__
    monkeypatch.setattr(
        "app.execution.dispatcher.SessionLocal",
        lambda: session_factory(bind=db_session.get_bind()),
    )

    with pytest.raises(DomainWorkFailed) as captured:
        DurableWorkDispatcher._scan_result(scan.id)

    assert captured.value.code == FailureCode.INTERNAL_INVARIANT_VIOLATION
    assert captured.value.retryable is False
    assert str(captured.value) == "Repository analysis storage is not ready."


def test_scan_budget_timeout_marks_domain_terminal(db_session, monkeypatch):
    scan = ScanModel(
        id=str(uuid4()),
        repository_url="https://github.com/org/repo.git",
        status=ScanStatus.RUNNING.value,
        model_metadata={"index_coverage": {"indexed_files": 10}},
    )
    db_session.add(scan)
    db_session.commit()
    session_factory = db_session.__class__
    monkeypatch.setattr(
        "app.execution.dispatcher.SessionLocal",
        lambda: session_factory(bind=db_session.get_bind()),
    )

    DurableWorkDispatcher._mark_domain_budget_stopped(
        SimpleNamespace(work_kind=WorkKind.SCAN, resource_id=scan.id)
    )
    db_session.expire_all()
    persisted = db_session.get(ScanModel, scan.id)

    assert persisted.status == ScanStatus.FAILED.value
    assert persisted.completed_at is not None
    assert persisted.model_metadata["failure_code"] == FailureCode.WORKFLOW_TIMEOUT.value
    assert persisted.model_metadata["index_coverage"] == {"indexed_files": 10}
    terminal_event = db_session.query(WorkflowEventModel).filter_by(scan_id=scan.id).one()
    assert terminal_event.event_type == "SCAN_FAILED"
    assert terminal_event.metadata_payload["coverage"] == "PARTIAL"


def test_get_scan_by_id(client, db_session):
    """GET /api/v1/scans/{id} returns scan details and status."""
    scan_id = str(uuid4())
    scan = ScanModel(
        id=scan_id,
        repository_url="https://github.com/org/sample-repo.git",
        branch="main",
        status=ScanStatus.COMPLETED.value,
        commit_hash="1234567890abcdef",
    )
    db_session.add(scan)
    db_session.commit()

    response = client.get(f"/api/v1/scans/{scan_id}")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == scan_id
    assert data["status"] == "COMPLETED"
    assert data["commit_hash"] == "1234567890abcdef"


def test_get_scan_preserves_aggregate_coverage_metadata(client, db_session):
    """Scan responses preserve truthful coverage rather than hiding it in a model envelope."""
    scan_id = str(uuid4())
    metadata = {
        "index_coverage": {"discovered_files": 593, "indexed_files": 514},
        "analysis_scope": {"files_processed": 328},
        "graph_coverage": {"total_nodes": 512, "total_edges": 494, "complete": False},
        "analysis_coverage": {"status": "UNAVAILABLE"},
        "scanner_coverage": [{"tool": "osv-scanner", "status": "UNAVAILABLE"}],
    }
    db_session.add(
        ScanModel(
            id=scan_id,
            repository_url="https://github.com/org/sample-repo.git",
            status=ScanStatus.COMPLETED.value,
            commit_hash="a" * 40,
            model_metadata=metadata,
        )
    )
    db_session.commit()

    response = client.get(f"/api/v1/scans/{scan_id}")

    assert response.status_code == 200
    assert response.json()["model_metadata"] == metadata


def test_list_scans_returns_only_current_users_scans(client, db_session):
    """GET /api/v1/scans returns a tenant-scoped durable scan history."""
    owned_scan = ScanModel(
        id=str(uuid4()),
        repository_url="https://github.com/org/owned.git",
        status=ScanStatus.COMPLETED.value,
    )
    other_scan = ScanModel(
        id=str(uuid4()),
        owner_user_id=str(uuid4()),
        repository_url="https://github.com/org/other.git",
        status=ScanStatus.COMPLETED.value,
    )
    db_session.add_all([owned_scan, other_scan])
    db_session.commit()

    response = client.get("/api/v1/scans")

    assert response.status_code == 200
    returned_ids = {scan["id"] for scan in response.json()}
    assert owned_scan.id in returned_ids
    assert other_scan.id not in returned_ids


@pytest.mark.parametrize(("grounded_findings", "evidence_reads"), [(1, 1), (250, 2)])
def test_scan_history_counts_grounded_findings_in_bounded_queries(
    client, db_session, grounded_findings, evidence_reads
):
    other_owner = client.get("/api/v1/auth/me").json()["id"]
    account = {"email": f"scan-history-{uuid4().hex}@example.com", "password": "Synthetic history account 42!"}
    registered = client.post("/api/v1/auth/register", json=account)
    assert registered.status_code == 201
    owner = registered.json()["id"]
    client.cookies.clear()
    assert client.post("/api/v1/auth/login", json=account).status_code == 200

    created_at = datetime(2025, 2, 1, tzinfo=timezone.utc)
    scan_ids = [str(uuid4()) for _ in range(4)]
    for index, scan_id in enumerate(scan_ids):
        db_session.add(ScanModel(
            id=scan_id,
            owner_user_id=other_owner if index == 3 else owner,
            repository_url="https://github.com/example/fixture.git",
            status=ScanStatus.COMPLETED.value,
            commit_hash="a" * 40,
            created_at=created_at + timedelta(seconds=index),
        ))
        valid_count = grounded_findings if index == 1 else int(index > 1)
        for evidence_commit in ("a" * 40,) * valid_count + ("b" * 40,):
            finding = FindingModel(
                id=str(uuid4()), scan_id=scan_id, title="Reviewed arithmetic", description="Synthetic evidence",
                verification_verdict=VerificationVerdict.CONFIRMED.value,
            )
            snippet = "total = units + 1"
            finding.evidences.append(EvidenceModel(
                id=str(uuid4()), file_path="fixture.py", start_line=1, end_line=1, code_snippet=snippet,
                context_notes=build_grounding_context_notes(
                    commit_sha=evidence_commit, file_path="fixture.py", start_line=1, end_line=1,
                    file_sha256=hashlib.sha256(snippet.encode()).hexdigest(),
                    snippet_sha256=hashlib.sha256(snippet.encode()).hexdigest(),
                ),
            ))
            db_session.add(finding)
    db_session.commit()
    db_session.expire_all()

    queries = []

    def record_read(_conn, _cursor, statement, parameters, _context, _many):
        queries.append((" ".join(statement.lower().split()), parameters))

    connection = db_session.get_bind()
    event.listen(connection, "before_cursor_execute", record_read)
    try:
        response = client.get("/api/v1/scans?limit=2&offset=1")
    finally:
        event.remove(connection, "before_cursor_execute", record_read)

    assert response.status_code == 200
    assert [(item["id"], item["findings_count"]) for item in response.json()] == [
        (scan_ids[1], grounded_findings), (scan_ids[0], 0),
    ]
    assert all(item["findings"] == [] for item in response.json())
    finding_reads = [params for query, params in queries if " from findings " in query]
    assert len(finding_reads) == 1
    assert set(finding_reads[0]) == {scan_ids[1], scan_ids[0], VerificationVerdict.CONFIRMED.value}
    assert sum(" from evidences " in query for query, _ in queries) == evidence_reads


def test_get_scan_not_found(client):
    """GET /api/v1/scans/{id} with unknown ID returns 404."""
    random_id = str(uuid4())
    response = client.get(f"/api/v1/scans/{random_id}")
    assert response.status_code == 404
    assert f"Scan with ID '{random_id}' not found" in response.json()["detail"]


def test_get_scan_findings(client, db_session):
    """GET /api/v1/scans/{id}/findings returns verified findings with evidence."""
    scan_id = str(uuid4())
    finding_id = str(uuid4())
    commit_sha = "a" * 40

    scan = ScanModel(
        id=scan_id,
        repository_url="https://github.com/org/sample-repo.git",
        status=ScanStatus.COMPLETED.value,
        commit_hash=commit_sha,
    )
    db_session.add(scan)

    finding = FindingModel(
        id=finding_id,
        scan_id=scan_id,
        title="Unverified Signature",
        description="JWT parsed without verification.",
        severity=Severity.HIGH.value,
        status=FindingStatus.OPEN.value,
        category="security",
        verification_verdict=VerificationVerdict.CONFIRMED.value,
        verification_reason="Code evidence confirms verify=False.",
    )
    canary = "ghp_" + "A" * 36
    snippet = f"token = '{canary}'\njwt.decode(token, verify=False)"
    evidence = EvidenceModel(
        id=str(uuid4()),
        finding_id=finding_id,
        file_path="src/auth.py",
        start_line=12,
        end_line=14,
        code_snippet=snippet,
        context_notes=build_grounding_context_notes(
            commit_sha=commit_sha,
            file_path="src/auth.py",
            start_line=12,
            end_line=14,
            file_sha256="3" * 64,
            snippet_sha256=hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        ),
    )
    finding.evidences.append(evidence)
    db_session.add(finding)
    db_session.commit()

    response = client.get(f"/api/v1/scans/{scan_id}/findings")
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["id"] == finding_id
    assert data[0]["title"] == "Unverified Signature"
    assert data[0]["severity"] == "HIGH"
    assert data[0]["verification_verdict"] == "CONFIRMED"
    assert len(data[0]["evidences"]) == 1
    assert data[0]["evidences"][0]["file_path"] == "src/auth.py"
    assert canary not in response.text
    assert "[REDACTED_GITHUB_TOKEN]" in data[0]["evidences"][0]["code_snippet"]


def test_scan_findings_paginate_only_canonically_grounded_rows(client, db_session):
    """An invalid confirmed row must not consume an API page slot."""
    scan_id = str(uuid4())
    commit_sha = "a" * 40
    base_time = datetime(2026, 10, 1, tzinfo=timezone.utc)
    db_session.add(ScanModel(
        id=scan_id, repository_url="https://github.com/org/pagination.git",
        status=ScanStatus.COMPLETED.value, commit_hash=commit_sha,
    ))
    valid_ids = []
    for index in range(3):
        finding_id = str(uuid4())
        finding = FindingModel(
            id=finding_id, scan_id=scan_id, title=f"Evidence {index}",
            description="Verified test fixture", severity=Severity.MEDIUM.value,
            status=FindingStatus.OPEN.value,
            verification_verdict=VerificationVerdict.CONFIRMED.value,
            created_at=base_time + timedelta(seconds=3 - index),
        )
        if index > 0:
            snippet = f"line {index}"
            finding.evidences.append(EvidenceModel(
                id=str(uuid4()), finding_id=finding_id, file_path="src/check.py",
                start_line=1, end_line=1, code_snippet=snippet,
                context_notes=build_grounding_context_notes(
                    commit_sha=commit_sha, file_path="src/check.py",
                    start_line=1, end_line=1, file_sha256="f" * 64,
                    snippet_sha256=hashlib.sha256(snippet.encode()).hexdigest(),
                ),
            ))
            valid_ids.append(finding_id)
        db_session.add(finding)
    db_session.commit()

    first = client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=0")
    second = client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=1")
    third = client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=2")
    assert [item["id"] for item in first.json()] == [valid_ids[0]]
    assert [item["id"] for item in second.json()] == [valid_ids[1]]
    assert third.json() == []
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["findings_count"] == 2


def test_adaptive_scan_presentation_is_owner_bound_and_advisory_only(client, db_session):
    from app.adaptive.core import Fact, digest
    from app.adaptive.scan_bridge import scan_owner_scope
    # The authenticated test client owns this scan; use the same persisted identity.
    owner = client.get("/api/v1/auth/me").json()["id"]
    repository_url = "https://github.com/org/adaptive.git"
    revision = "a" * 40
    fact = Fact(digest(repository_url), revision, digest("source"), digest("path"), 2,
                "int", "none", "sync")
    from app.adaptive.core import fact_payload
    report = {"repository": digest(repository_url), "revision": revision, "version": 1,
        "proposal": digest("rule"), "advisories": [{"fact": fact.identity, "line": 2,
        "status": "ADVISORY_ONLY"}], "facts": [fact_payload(fact)],
        "coverage": {"python_files": 1, "examined": 1, "analyzed": 1, "unavailable": 0,
        "source_bytes": 10, "stop_reason": None, "complete": True},
        "classification": "ADVISORY_ONLY", "policy": "manifest-advisory/1"}
    report["report_digest"] = digest(report)
    envelope = {"status": "completed", "classification": "ADVISORY_ONLY",
        "policy": "scan-advisory/1", "owner": scan_owner_scope(owner), "report": report}
    scan = ScanModel(id=str(uuid4()), owner_user_id=owner, repository_url=repository_url,
                     commit_hash=revision, status=ScanStatus.COMPLETED.value,
                     model_metadata={"adaptive_analysis": envelope})
    db_session.add(scan)
    db_session.commit()
    result = client.get(f"/api/v1/scans/{scan.id}")
    assert result.status_code == 200
    data = result.json()
    view = data["model_metadata"]["adaptive_analysis"]
    assert data["findings_count"] == 0
    assert view["classification"] == "ADVISORY_ONLY" and view["status"] == "completed"
    assert view["advisories"] == [{"fact": fact.identity, "path_digest": fact.path_digest,
        "line": 2, "declared_type": "int", "returned_type": "none", "supporting_files": 0}]
    assert "owner" not in view and "report" not in view
    assert db_session.get(ScanModel, scan.id).model_metadata["adaptive_analysis"] == envelope
    scan.model_metadata = {"adaptive_analysis": {**envelope, "owner": digest("another owner")}}
    db_session.commit()
    assert client.get(f"/api/v1/scans/{scan.id}").json()["model_metadata"]["adaptive_analysis"] == {
        "status": "unavailable", "classification": "ADVISORY_ONLY"}
    scan.model_metadata = {"adaptive_analysis": {**envelope, "report": {**report, "version": 2}}}
    db_session.commit()
    assert client.get(f"/api/v1/scans/{scan.id}").json()["model_metadata"]["adaptive_analysis"]["status"] == "unavailable"


def test_adaptive_registry_status_is_read_only_and_owner_scoped(client, tmp_path, monkeypatch):
    from app.adaptive.core import LocalKnowledge, digest
    from app.adaptive.scan_bridge import scan_owner_scope
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    owner_id = client.get("/api/v1/auth/me").json()["id"]
    owner = scan_owner_scope(owner_id)
    settings = SimpleNamespace(ADAPTIVE_REGISTRY_DIRECTORY=str(tmp_path),
        ADAPTIVE_CHECKPOINT_DIRECTORY="", is_production=False)
    monkeypatch.setattr("app.api.routes.adaptive.get_settings", lambda: settings)
    # An unrelated provisioned registry must never appear for this session.
    other = LocalKnowledge(tmp_path / (digest("other") + ".sqlite3"), digest("other"), digest("exp"))
    other.close()
    url = "/api/v1/adaptive/registry"
    assert client.get(url).json()["status"] == "unavailable"
    path = tmp_path / (owner + ".sqlite3")
    db = LocalKnowledge(path, owner, digest("experiment"))
    keys = [Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex() for _ in range(3)]
    db.enroll_reviewers(keys[0], keys[1])
    db.enroll_approver(keys[2])
    db.close()
    before = path.read_bytes()
    response = client.get(url)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    view = response.json()
    assert view["status"] == "available" and not view["active"]
    assert view["administration"] == "operator_signed_cli"
    assert view["roles_enrolled"] == ["approval", "development", "validation"]
    assert all(key not in response.text for key in keys)
    assert str(path) not in response.text and owner not in response.text
    assert path.read_bytes() == before
    settings.is_production = True
    assert client.get(url).json()["status"] == "unavailable"
    assert client.post(url, json={}).status_code == 405
    client.cookies.clear()
    assert client.get(url).status_code == 401
