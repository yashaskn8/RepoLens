"""Security, tenant isolation, SSRF, secret redaction, and observability tests for A2A."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from a2a import types as a2a_types

from app.a2a.client import A2APeerPolicyError, sanitize_peer_response_item, validate_peer_agent_url
from app.a2a.proto import data_part, text_part
from app.core.config import Settings
from app.models.scan import ScanModel
from app.models.user import UserModel
from app.observability import tracing
from app.schemas.enums import ScanStatus
from app.services.auth_service import AuthService


def _create_user_and_bearer(db_session, email: str) -> tuple[UserModel, str]:
    auth_svc = AuthService(db_session)
    user = auth_svc.register_user(email=email, password="StrongTestPassword123!")
    token, _csrf, _sess = auth_svc.create_session(user)
    return user, token


def test_bearer_token_issue_and_revocation_fail_closed(client: TestClient, db_session) -> None:
    client.post(
        "/api/v1/auth/register",
        json={"email": "a2a-user@example.com", "password": "VeryStrongPassword123!"},
    )
    token_resp = client.post(
        "/api/v1/auth/a2a-token",
        json={"email": "a2a-user@example.com", "password": "VeryStrongPassword123!"},
    )
    assert token_resp.status_code == 200
    assert "no-store" in (token_resp.headers.get("cache-control") or "")
    body = token_resp.json()
    assert body["token_type"] == "Bearer"
    token = body["access_token"]

    # Valid Bearer token reaches A2A
    ok_resp = client.post(
        "/api/v1/a2a",
        headers={"Authorization": f"Bearer {token}", "A2A-Version": "1.0"},
        json={"jsonrpc": "2.0", "id": "1", "method": "ListTasks", "params": {}},
    )
    assert ok_resp.status_code == 200

    # Revoke token
    rev_resp = client.post(
        "/api/v1/auth/a2a-token/revoke",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert rev_resp.status_code == 200

    # Revoked token fails closed with 401
    rejected = client.post(
        "/api/v1/a2a",
        headers={"Authorization": f"Bearer {token}", "A2A-Version": "1.0"},
        json={"jsonrpc": "2.0", "id": "2", "method": "ListTasks", "params": {}},
    )
    assert rejected.status_code == 401
    assert rejected.headers.get("www-authenticate") == "Bearer"


def test_cookie_auth_still_enforces_csrf_while_invalid_bearer_fails_closed(client: TestClient) -> None:
    # Default TestClient fixture has cookies + X-CSRF-Token; drop X-CSRF-Token -> must reject CSRF!
    no_csrf_client = TestClient(client.app)
    no_csrf_client.cookies.set("repolens_session", client.cookies["repolens_session"])
    no_csrf_client.cookies.set("repolens_csrf", client.cookies["repolens_csrf"])

    resp = no_csrf_client.post(
        "/api/v1/a2a",
        json={"jsonrpc": "2.0", "id": "1", "method": "ListTasks", "params": {}},
    )
    assert resp.status_code == 403

    # Even with valid cookie + CSRF, invalid Authorization Bearer header must NEVER fall back to cookie!
    bad_bearer = client.post(
        "/api/v1/a2a",
        headers={"Authorization": "Bearer forged-invalid-token"},
        json={"jsonrpc": "2.0", "id": "1", "method": "ListTasks", "params": {}},
    )
    assert bad_bearer.status_code == 401


def test_strict_cross_tenant_task_and_resource_isolation(client: TestClient, db_session) -> None:
    user_a, token_a = _create_user_and_bearer(db_session, "tenant-a@example.com")
    _user_b, token_b = _create_user_and_bearer(db_session, "tenant-b@example.com")

    scan_a = ScanModel(
        id=str(uuid4()),
        repository_url="https://github.com/org/private-a.git",
        branch="main",
        commit_hash="1" * 40,
        owner_user_id=user_a.id,
        status=ScanStatus.COMPLETED.value,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(scan_a)
    db_session.commit()

    # Tenant A creates task
    resp_a = client.post(
        "/api/v1/a2a",
        headers={"Authorization": f"Bearer {token_a}", "A2A-Version": "1.0"},
        json={
            "jsonrpc": "2.0",
            "id": "a1",
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-a1",
                    "role": "ROLE_USER",
                    "parts": [{"data": {"skill_id": "inspect-repository-evidence", "scan_id": scan_a.id}}],
                }
            },
        },
    )
    assert resp_a.status_code == 200
    task_a_id = resp_a.json()["result"]["task"]["id"]

    headers_b = {"Authorization": f"Bearer {token_b}", "A2A-Version": "1.0"}

    # Tenant B cannot get, cancel, or list Tenant A's task
    get_b = client.get(f"/api/v1/a2a/tasks/{task_a_id}", headers=headers_b)
    assert get_b.status_code == 404

    list_b = client.post(
        "/api/v1/a2a",
        headers=headers_b,
        json={"jsonrpc": "2.0", "id": "b1", "method": "ListTasks", "params": {}},
    )
    assert list_b.json()["result"].get("tasks", []) == []

    # Tenant B cannot spoof Tenant A in params.tenant or REST /{tenant}
    spoof_rpc = client.post(
        "/api/v1/a2a",
        headers=headers_b,
        json={
            "jsonrpc": "2.0",
            "id": "b2",
            "method": "GetTask",
            "params": {"id": task_a_id, "tenant": user_a.id},
        },
    )
    assert "error" in spoof_rpc.json()

    spoof_rest = client.get(f"/api/v1/a2a/{user_a.id}/tasks/{task_a_id}", headers=headers_b)
    assert spoof_rest.status_code in (400, 403, 404)

    # Tenant B cannot inspect Tenant A's scan_id either
    idor_skill = client.post(
        "/api/v1/a2a",
        headers=headers_b,
        json={
            "jsonrpc": "2.0",
            "id": "b3",
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-b3",
                    "role": "ROLE_USER",
                    "parts": [{"data": {"skill_id": "inspect-repository-evidence", "scan_id": scan_a.id}}],
                }
            },
        },
    )
    assert idor_skill.json()["result"]["task"]["status"]["state"] == "TASK_STATE_REJECTED"


def test_unsupported_skill_and_oversized_payload_rejected(client: TestClient, db_session) -> None:
    _user, token = _create_user_and_bearer(db_session, "validator@example.com")
    headers = {"Authorization": f"Bearer {token}", "A2A-Version": "1.0"}

    bad_skill = client.post(
        "/api/v1/a2a",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "bad-1",
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-bad-1",
                    "role": "ROLE_USER",
                    "parts": [{"data": {"skill_id": "execute-arbitrary-shell", "cmd": "rm -rf /"}}],
                }
            },
        },
    )
    assert bad_skill.status_code == 200
    assert bad_skill.json()["result"]["task"]["status"]["state"] == "TASK_STATE_REJECTED"

    # Oversized JSON-RPC request hits RequestBodyLimitMiddleware -> 413
    oversized = client.post(
        "/api/v1/a2a",
        headers={**headers, "Content-Type": "application/json"},
        content=b'{"jsonrpc":"2.0","id":"big","method":"ListTasks","params":{"pad":"' + b"x" * 1_100_000 + b'"}}',
    )
    assert oversized.status_code == 413


def test_outbound_ssrf_and_peer_response_redaction() -> None:
    prod_settings = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        AI_EXECUTION_MODE="DETERMINISTIC", LOCAL_LLM_ENABLED=False, LOCAL_EMBEDDING_ENABLED=False,
        DATABASE_URL="postgresql+psycopg://repolens:secret@db.example/repolens",
        CHECKPOINT_BACKEND="POSTGRES",
        CHECKPOINT_DATABASE_URL="postgresql+psycopg://repolens:secret@db.example/repolens",
        AUTH_COOKIE_SECURE=True,
        ARTIFACT_DEPLOYMENT_MODE="single_persistent_local",
        CORS_ORIGINS=["https://app.example"],
        TRUSTED_HOSTS=["app.example"],
        A2A_ALLOW_LOOPBACK_PEERS=False,
    )
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/a2a",
        "http://127.0.0.1:9000",
        "http://public.example.com/a2a",
        "https://user:pass@agent.example.com",
    ]:
        with pytest.raises(A2APeerPolicyError):
            validate_peer_agent_url(bad_url, settings=prod_settings)

    assert validate_peer_agent_url("https://1.1.1.1/a2a", settings=prod_settings) == "https://1.1.1.1/a2a"
    assert validate_peer_agent_url("http://127.0.0.1:9000", allow_loopback=True) == "http://127.0.0.1:9000"

    # Peer response containing secret tokens & instructions remains untrusted and redacted
    secret_msg = a2a_types.Message(
        message_id="m1",
        role=a2a_types.Role.ROLE_AGENT,
        parts=[
            text_part("Authorization: Bearer super_secret_token_1234567890"),
            data_part({"api_key": "ghp_secret12345678901234567890123456", "claim": "unverified"}),
        ],
    )
    sanitized = sanitize_peer_response_item(secret_msg)
    assert sanitized["untrusted_external_peer_data"] is True
    serialized = str(sanitized)
    assert "super_secret_token" not in serialized
    assert "ghp_secret" not in serialized


def test_a2a_spans_remain_content_free(client: TestClient, db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(tracing, "_configured", True)
    monkeypatch.setattr(tracing, "_enabled", True)
    monkeypatch.setattr(tracing, "_provider", provider)
    monkeypatch.setattr(tracing, "_tracer", provider.get_tracer("repolens-a2a-test", "1"))

    try:
        _user, token = _create_user_and_bearer(db_session, "otel-a2a@example.com")
        client.post(
            "/api/v1/a2a",
            headers={"Authorization": f"Bearer {token}", "A2A-Version": "1.0"},
            json={
                "jsonrpc": "2.0",
                "id": "otel-1",
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-otel-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "PRIVATE_SOURCE_SECRET_CONTENT", "mediaType": "text/plain"}],
                    }
                },
            },
        )
        spans = [s for s in exporter.get_finished_spans() if s.name.startswith("repolens.a2a.")]
        assert spans
        for sp in spans:
            attrs_text = str(dict(sp.attributes))
            assert "PRIVATE_SOURCE_SECRET_CONTENT" not in attrs_text
    finally:
        provider.shutdown()
