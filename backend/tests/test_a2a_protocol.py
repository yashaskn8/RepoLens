"""Standards compliance, durable TaskStore, skills, and official SDK interop tests for A2A."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import httpx
import json
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import URL, create_engine, text
from sqlalchemy.orm import sessionmaker

from a2a import types as a2a_types
from a2a.server.context import ServerCallContext

from app.a2a.auth import RepoLensA2AUser
from app.a2a.client import RepoLensA2AClient
from app.a2a.db import open_a2a_db_session
from app.a2a.task_store import RepoLensA2ATaskStore
from app.cli.create_operator import create_or_elevate_operator
from app.core.config import get_settings
from app.core.database import Base, get_db
from app.execution.types import DomainOutcome, ExecutionState
from app.main import app
from app.models.a2a import A2ATaskModel
from app.models.execution import WorkItemModel
from app.models.finding import EvidenceModel, FindingModel
from app.models.intelligence import IndexFactModel, IndexProjectionModel, IndexSnapshotModel
from app.models.patch import PatchModel
from app.models.scan import ScanModel
from app.models.user import UserModel
from app.schemas.auth import CurrentUser
from app.schemas.enums import FindingStatus, PatchStatus, ScanStatus, Severity, VerificationVerdict
from app.services.auth_service import AuthService
from app.services.finding_grounding import build_grounding_context_notes


def _mint_bearer_for_default_user(client: TestClient, db_session) -> tuple[str, UserModel]:
    user = db_session.query(UserModel).filter_by(email="default_test_user@example.com").one()
    raw_token, _csrf, _session = AuthService(db_session).create_session(user)
    return raw_token, user


def _create_completed_scan_with_finding(
    db_session,
    *,
    owner_user_id: str,
    confirmed: bool = True,
) -> tuple[ScanModel, FindingModel]:
    scan_id = str(uuid4())
    commit_sha = "a" * 40
    repo_url = "https://github.com/octocat/Hello-World.git"
    scan = ScanModel(
        id=scan_id,
        repository_url=repo_url,
        branch="main",
        commit_hash=commit_sha,
        owner_user_id=owner_user_id,
        status=ScanStatus.COMPLETED.value,
        created_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        model_metadata={"verification_summary": {"canonical_confirmed_findings": 1 if confirmed else 0}},
    )
    db_session.add(scan)

    finding_id = str(uuid4())
    verdict = VerificationVerdict.CONFIRMED.value if confirmed else VerificationVerdict.POSSIBLE.value
    ev_id = str(uuid4())
    finding = FindingModel(
        id=finding_id,
        scan_id=scan_id,
        title="Unsafe dynamic path join in handler",
        description="User-controlled path parameter reaches file read without normalization.",
        severity=Severity.HIGH.value,
        category="security",
        status=FindingStatus.OPEN.value,
        verification_verdict=verdict,
        verification_reason="Matched verified AST and evidence anchor." if confirmed else "Missing sanitization proof.",
        model_metadata={
            "provenance": {
                "commit_sha": commit_sha,
                "scan_id": scan_id,
                "finding_artifact_id": f"art-{finding_id}",
                "verifier_version": "canonical-v1",
            },
            "atomic_claims": [
                {
                    "claim_id": "claim-source",
                    "claim_type": "SOURCE_BEHAVIOR",
                    "claim_text": "Path query parameter enters read_file",
                    "evidence_ids": [ev_id],
                    "depends_on": [],
                    "verification_state": "VERIFIED" if confirmed else "INSUFFICIENT",
                    "verification_reason": "Verified AST node" if confirmed else "Unresolved flow",
                }
            ],
        },
    )
    snippet = "def read_file(file_path: str): return open(os.path.join('/var/data', file_path)).read()"
    snippet_sha = hashlib.sha256(snippet.encode("utf-8")).hexdigest()
    file_sha = hashlib.sha256(snippet.encode("utf-8")).hexdigest()
    grounding_notes = (
        build_grounding_context_notes(
            commit_sha=commit_sha,
            file_path="app/server.py",
            start_line=12,
            end_line=15,
            file_sha256=file_sha,
            snippet_sha256=snippet_sha,
        )
        if confirmed
        else "Unverified AST span."
    )
    finding.evidences.append(
        EvidenceModel(
            id=ev_id,
            finding_id=finding_id,
            file_path="app/server.py",
            start_line=12,
            end_line=15,
            code_snippet=snippet,
            context_notes=grounding_notes,
        )
    )
    db_session.add(finding)

    repo_id = hashlib.sha256(repo_url.encode("utf-8")).hexdigest()[:32]
    snapshot_id = hashlib.sha256(f"{scan_id}:snap".encode("utf-8")).hexdigest()[:32]
    proj_id = hashlib.sha256(f"{scan_id}:proj".encode("utf-8")).hexdigest()[:32]
    db_session.add(
        IndexSnapshotModel(
            id=snapshot_id,
            tenant_id=owner_user_id,
            repository_id=repo_id,
            commit_sha=commit_sha,
            policy_digest="b" * 64,
            root_tree_id="c" * 32,
            status="READY",
            coverage={"mode": "COMPLETE"},
        )
    )
    db_session.add(
        IndexProjectionModel(
            id=proj_id,
            tenant_id=owner_user_id,
            repository_id=repo_id,
            content_hash="d" * 64,
            producer_digest="e" * 64,
            payload={"file_path": "app/server.py"},
            payload_bytes=32,
        )
    )
    db_session.add(
        IndexFactModel(
            projection_id=proj_id,
            fact_id="fact-read-file",
            tenant_id=owner_user_id,
            repository_id=repo_id,
            kind="symbol",
            lookup="read_file",
            target="app/server.py:12",
            path="app/server.py",
            payload={"kind": "function", "line": 12},
        )
    )
    db_session.commit()
    return scan, finding


def test_agent_card_discovery_and_etag_caching(client: TestClient) -> None:
    resp = client.get("/.well-known/agent-card.json")
    assert resp.status_code == 200
    assert resp.headers.get("etag")
    assert "public" in (resp.headers.get("cache-control") or "")

    card = resp.json()
    assert card["name"] == "RepoLens Repository Intelligence Agent"
    assert card["capabilities"]["streaming"] is True
    assert card["capabilities"]["extendedAgentCard"] is True
    skill_ids = {s["id"] for s in card["skills"]}
    assert skill_ids == {
        "inspect-deterministic-agents",
        "inspect-repository-evidence",
        "verify-finding-claims",
        "analyze-repository",
        "analyze-pull-request-impact",
        "propose-remediation-plan",
    }
    bindings = {i["protocolBinding"]: i["url"] for i in card["supportedInterfaces"]}
    assert bindings["JSONRPC"].endswith("/api/v1/a2a")
    assert bindings["HTTP+JSON"].endswith("/api/v1/a2a")
    assert "bearerAuth" in card["securitySchemes"]

    # Conditional 304 check
    etag = resp.headers["etag"]
    cached_resp = client.get("/.well-known/agent-card.json", headers={"If-None-Match": etag})
    assert cached_resp.status_code == 304


@pytest.mark.asyncio
async def test_official_sdk_client_jsonrpc_and_rest_interop(client: TestClient, db_session) -> None:
    bearer, user = _mint_bearer_for_default_user(client, db_session)
    scan, finding = _create_completed_scan_with_finding(db_session, owner_user_id=user.id, confirmed=True)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as http_client:
        # 1. JSON-RPC via official SDK ClientFactory + A2ACardResolver + AuthInterceptor
        rpc_client = RepoLensA2AClient(
            allow_loopback=True,
            httpx_client=http_client,
            bearer_token=bearer,
            preferred_bindings=["JSONRPC"],
        )
        card = await rpc_client.discover_agent_card("http://127.0.0.1:8000")
        assert len(card.skills) == 6

        events = await rpc_client.send_task(
            "http://127.0.0.1:8000",
            skill_id="inspect-repository-evidence",
            data={"scan_id": scan.id, "query": "read_file"},
            streaming=True,
        )
        assert events
        final_rpc = events[-1]
        assert final_rpc["state"] == "TASK_STATE_COMPLETED"
        task_id = final_rpc["task_id"]

        # Fetch complete task via GetTask & verify artifact + list via ListTasks
        fetched = await rpc_client.get_task("http://127.0.0.1:8000", task_id)
        assert fetched["state"] == "TASK_STATE_COMPLETED"
        art_data = fetched["artifacts"][0]["parts"][0]["data"]
        assert art_data["abstained"] is False
        assert art_data["verified_findings_returned"] == 1
        assert art_data["indexed_facts_returned"] == 1
        listed = await rpc_client.list_tasks("http://127.0.0.1:8000")
        assert any(t["task_id"] == task_id for t in listed)

        # 2. HTTP+JSON REST transport via official SDK ClientFactory
        rest_client = RepoLensA2AClient(
            allow_loopback=True,
            httpx_client=http_client,
            bearer_token=bearer,
            preferred_bindings=["HTTP+JSON"],
        )
        rest_events = await rest_client.send_task(
            "http://127.0.0.1:8000",
            skill_id="verify-finding-claims",
            data={"finding_id": finding.id},
            streaming=False,
        )
        assert rest_events
        final_rest = rest_events[-1]
        assert final_rest["state"] == "TASK_STATE_COMPLETED"
        rest_data = final_rest["artifacts"][0]["parts"][0]["data"]
        assert rest_data["is_canonical_confirmed"] is True
        assert rest_data["abstained"] is False

        rest_fetched = await rest_client.get_task("http://127.0.0.1:8000", final_rest["task_id"])
        assert rest_fetched["task_id"] == final_rest["task_id"]


def test_v03_jsonrpc_compat_and_extended_card(client: TestClient, db_session) -> None:
    bearer, user = _mint_bearer_for_default_user(client, db_session)
    scan, _finding = _create_completed_scan_with_finding(db_session, owner_user_id=user.id, confirmed=False)
    headers = {"Authorization": f"Bearer {bearer}", "A2A-Version": "1.0"}

    # Authenticated extended card
    ext_resp = client.post(
        "/api/v1/a2a",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "ext-1", "method": "GetExtendedAgentCard", "params": {}},
    )
    assert ext_resp.status_code == 200
    ext_card = ext_resp.json()["result"]
    extensions = ext_card["capabilities"]["extensions"]
    assert extensions and extensions[0]["uri"] == "urn:repolens:a2a:execution-contract:v1"
    assert extensions[0]["params"]["human_approval_required_for_patches"] is True

    # v0.3 legacy JSON-RPC send + get checking abstention for non-confirmed finding
    v03_send = client.post(
        "/api/v1/a2a",
        headers={"Authorization": f"Bearer {bearer}"},
        json={
            "jsonrpc": "2.0",
            "id": "v03-1",
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-v03-1",
                    "role": "user",
                    "parts": [
                        {
                            "kind": "text",
                            "text": json.dumps({"skill_id": "inspect-repository-evidence", "scan_id": scan.id, "query": "nonexistent_symbol_xyz"}),
                        }
                    ],
                }
            },
        },
    )
    assert v03_send.status_code == 200
    result = v03_send.json()["result"]
    assert result["artifacts"][0]["parts"][0]["data"]["abstained"] is True


def test_async_repository_scan_submit_cancel_and_restart_reconciliation(client: TestClient, db_session) -> None:
    bearer, user = _mint_bearer_for_default_user(client, db_session)
    headers = {"Authorization": f"Bearer {bearer}", "A2A-Version": "1.0"}

    # 1. Submit non-blocking scan via returnImmediately=True
    rpc_req = {
        "jsonrpc": "2.0",
        "id": "scan-1",
        "method": "SendMessage",
        "params": {
            "configuration": {"returnImmediately": True},
            "message": {
                "messageId": "m-scan-1",
                "role": "ROLE_USER",
                "parts": [
                    {
                        "data": {
                            "skill_id": "analyze-repository",
                            "repository_url": "https://github.com/octocat/Hello-World",
                            "branch": "main",
                            "idempotency_key": "a2a-scan-test-key-01",
                        },
                        "mediaType": "application/json",
                    }
                ],
            },
        },
    }
    resp = client.post("/api/v1/a2a", headers=headers, json=rpc_req)
    assert resp.status_code == 200
    task = resp.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_SUBMITTED"
    task_id = task["id"]
    work_item_id = task["metadata"]["work_item_id"]
    scan_id = task["metadata"]["resource_id"]

    db_row = db_session.query(A2ATaskModel).filter_by(id=task_id).one()
    assert db_row.work_item_id == work_item_id
    assert db_row.tenant_id == user.id

    # 2. Simulate background worker completing WorkItem & Scan directly in DB, then verify GetTask reconciles cleanly
    work_item = db_session.query(WorkItemModel).filter_by(id=work_item_id).one()
    scan = db_session.query(ScanModel).filter_by(id=scan_id).one()
    now = datetime.now(timezone.utc)
    work_item.state = ExecutionState.SUCCEEDED.value
    work_item.domain_outcome = DomainOutcome.COMPLETE.value
    work_item.terminal_at = now
    scan.status = ScanStatus.COMPLETED.value
    scan.commit_hash = "f" * 40
    db_session.commit()

    get_resp = client.post(
        "/api/v1/a2a",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "scan-get", "method": "GetTask", "params": {"id": task_id}},
    )
    assert get_resp.status_code == 200
    reconciled = get_resp.json()["result"]
    assert reconciled["status"]["state"] == "TASK_STATE_COMPLETED"
    assert reconciled["artifacts"][0]["parts"][0]["data"]["scan_id"] == scan_id

    # 3. Submit second scan and test CancelTask -> WorkItem cancelled
    rpc_req["id"] = "scan-2"
    rpc_req["params"]["message"]["messageId"] = "m-scan-2"
    rpc_req["params"]["message"]["parts"][0]["data"]["idempotency_key"] = "a2a-scan-test-key-02"
    resp2 = client.post("/api/v1/a2a", headers=headers, json=rpc_req)
    task2 = resp2.json()["result"]["task"]
    cancel_resp = client.post(
        "/api/v1/a2a",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "scan-cancel", "method": "CancelTask", "params": {"id": task2["id"]}},
    )
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["result"]["status"]["state"] == "TASK_STATE_CANCELED"
    work_item2 = db_session.query(WorkItemModel).filter_by(id=task2["metadata"]["work_item_id"]).one()
    assert work_item2.state == ExecutionState.CANCELLED.value


@pytest.fixture
def a2a_catalog(tmp_path, monkeypatch):
    engine = create_engine(URL.create('sqlite', database=str(tmp_path / 'a2a.sqlite3')))
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)

    def request_db():
        with sessions() as db:
            yield db

    # This approval test drives its own work-item completion. The A2A SDK's
    # task consumer still runs and gets its own real transaction.
    monkeypatch.setattr(get_settings(), 'EXECUTION_ROLE', 'api')
    monkeypatch.setitem(app.dependency_overrides, get_db, request_db)
    try:
        with sessions() as setup_db:
            create_or_elevate_operator(setup_db, email='default_test_user@example.com', password='DefaultTestPass12345!')
            with TestClient(app) as client:
                yield client, setup_db
    finally:
        engine.dispose()


def test_a2a_task_store_and_setup_own_independent_connections(a2a_catalog):
    _, db_session = a2a_catalog
    setup_connection = db_session.connection().connection.dbapi_connection
    with open_a2a_db_session(db_override=app.dependency_overrides[get_db]) as task_store_db:
        assert task_store_db.connection().connection.dbapi_connection is not setup_connection
        assert task_store_db.execute(text('SELECT 1')).scalar_one() == 1
        task_store_db.rollback()
        assert db_session.execute(text('SELECT 1')).scalar_one() == 1


def test_remediation_skill_pauses_at_human_approval_boundary(a2a_catalog) -> None:
    client, db_session = a2a_catalog
    bearer, user = _mint_bearer_for_default_user(client, db_session)
    scan, finding = _create_completed_scan_with_finding(db_session, owner_user_id=user.id, confirmed=True)
    headers = {"Authorization": f"Bearer {bearer}", "A2A-Version": "1.0"}

    # Pre-seed a PatchModel awaiting human approval (VERIFIED, never APPROVED)
    patch_row = PatchModel(
        id=str(uuid4()),
        scan_id=scan.id,
        finding_id=finding.id,
        status=PatchStatus.VERIFIED.value,
        unified_diff="--- a/app/server.py\n+++ b/app/server.py\n",
        files_modified=["app/server.py"],
        explanation="Resolve path traversal via canonical confinement.",
        expected_behavior_change="Reject traversal outside /var/data.",
    )
    db_session.add(patch_row)
    db_session.commit()

    resp = client.post(
        "/api/v1/a2a",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "rem-1",
            "method": "SendMessage",
            "params": {
                "configuration": {"returnImmediately": True},
                "message": {
                    "messageId": "m-rem-1",
                    "role": "ROLE_USER",
                    "parts": [{"data": {"skill_id": "propose-remediation-plan", "finding_id": finding.id, "mode": "fix_plan"}}],
                },
            },
        },
    )
    assert resp.status_code == 200
    task = resp.json()["result"]["task"]
    work = db_session.query(WorkItemModel).filter_by(id=task["metadata"]["work_item_id"]).one()
    work.state = ExecutionState.SUCCEEDED.value
    work.terminal_at = datetime.now(timezone.utc)
    db_session.commit()

    get_resp = client.get(f"/api/v1/a2a/tasks/{task['id']}", headers=headers)
    assert get_resp.status_code == 200
    reconciled = get_resp.json()
    assert reconciled["status"]["state"] == "TASK_STATE_INPUT_REQUIRED"
    db_session.refresh(patch_row)
    assert patch_row.status == PatchStatus.VERIFIED.value


@pytest.mark.asyncio
async def test_durable_task_store_survives_instance_recreation(client: TestClient, db_session) -> None:
    user = db_session.query(UserModel).filter_by(email="default_test_user@example.com").one()
    cur_user = CurrentUser(id=user.id, email=user.email, role=user.role, is_active=True, session_id="sess-1")

    def override_get_db():
        yield db_session

    ctx = ServerCallContext(
        user=RepoLensA2AUser(cur_user),
        tenant=user.id,
        state={"_db_override": override_get_db},
    )
    task = a2a_types.Task(
        id=str(uuid4()),
        context_id=str(uuid4()),
        status=a2a_types.TaskStatus(state=a2a_types.TaskState.TASK_STATE_COMPLETED),
    )
    store1 = RepoLensA2ATaskStore()
    await store1.save(task, ctx)

    # Fresh TaskStore instance reading from durable DB
    store2 = RepoLensA2ATaskStore()
    loaded = await store2.get(task.id, ctx)
    assert loaded is not None
    assert loaded.id == task.id
    assert loaded.status.state == a2a_types.TaskState.TASK_STATE_COMPLETED


@pytest.mark.asyncio
async def test_deterministic_agent_report_a2a_interop(client, db_session):
    bearer, user = _mint_bearer_for_default_user(client, db_session)
    scan, _ = _create_completed_scan_with_finding(db_session, owner_user_id=user.id)
    from app.agent_runtime.deterministic_harness import build_agent_report
    scan.model_metadata = {"deterministic_agent_report": build_agent_report(
        {"model_executions": []}, {}, {}, scan_id=scan.id, commit_sha=scan.commit_hash,
    )}
    db_session.commit()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://127.0.0.1:8000") as http_client:
        rpc = RepoLensA2AClient(allow_loopback=True, httpx_client=http_client,
                               bearer_token=bearer, preferred_bindings=["JSONRPC"])
        events = await rpc.send_task("http://127.0.0.1:8000",
            skill_id="inspect-deterministic-agents",
            data={"scan_id": scan.id, "agent_id": "performance"}, streaming=True)
        assert events[-1]["state"] == "TASK_STATE_COMPLETED"
        result = await rpc.get_task("http://127.0.0.1:8000", events[-1]["task_id"])
        data = result["artifacts"][0]["parts"][0]["data"]
        assert data["abstained"] is True
        assert data["agent_statuses"] == {"performance": "LIMITED"}
        assert data["model_execution_records"] == 0
