"""Agent2Agent (A2A) protocol interoperability subsystem for RepoLens."""

from app.a2a.auth import (
    RepoLensA2AUser,
    RepoLensCallContextBuilder,
    authenticate_a2a_request,
    current_user_from_call_context,
    extract_bearer_token,
)
from app.a2a.card import build_repolens_agent_card, build_repolens_skills, resolve_a2a_base_url
from app.a2a.client import A2APeerPolicyError, RepoLensA2AClient, sanitize_peer_response_item, validate_peer_agent_url
from app.a2a.executor import RepoLensAgentExecutor
from app.a2a.routes import RepoLensA2ARequestHandler, mount_a2a_routes
from app.a2a.task_store import RepoLensA2ATaskStore

__all__ = [
    "A2APeerPolicyError",
    "RepoLensA2AClient",
    "RepoLensA2ARequestHandler",
    "RepoLensA2ATaskStore",
    "RepoLensA2AUser",
    "RepoLensAgentExecutor",
    "RepoLensCallContextBuilder",
    "authenticate_a2a_request",
    "build_repolens_agent_card",
    "build_repolens_skills",
    "current_user_from_call_context",
    "extract_bearer_token",
    "mount_a2a_routes",
    "resolve_a2a_base_url",
    "sanitize_peer_response_item",
    "validate_peer_agent_url",
]
