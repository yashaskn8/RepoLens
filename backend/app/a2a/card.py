"""Canonical A2A AgentCard definitions for RepoLens."""

from __future__ import annotations

from urllib.parse import urlparse

from a2a import types as a2a_types

from app.a2a.proto import dict_to_struct
from app.core.config import Settings, get_settings
from app.mcp.constants import MCP_AGENT_TOOL_ALLOWLIST


def resolve_a2a_base_url(fallback_base_url: str, settings: Settings | None = None) -> str:
    """Resolve canonical public origin for published A2A interfaces without exposing credentials."""
    cfg = settings or get_settings()
    configured = (cfg.A2A_PUBLIC_BASE_URL or "").strip().rstrip("/")
    if configured:
        return configured
    parsed = urlparse((fallback_base_url or "http://127.0.0.1:8000").strip())
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return "http://127.0.0.1:8000"


def build_repolens_skills() -> list[a2a_types.AgentSkill]:
    """Return non-sensitive A2A skill descriptors backed by real RepoLens workflows."""
    return [
        a2a_types.AgentSkill(
            id="inspect-deterministic-agents",
            name="Inspect Deterministic Agent Coverage",
            description="Read recorded, tenant-bound agent execution and coverage states; no inference or repository execution.",
            tags=["deterministic", "agent-harness", "coverage", "read-only"],
            examples=['{"skill_id":"inspect-deterministic-agents","scan_id":"<uuid>","agent_id":"performance"}'],
            input_modes=["application/json"], output_modes=["application/json"],
        ),
        a2a_types.AgentSkill(
            id="inspect-repository-evidence",
            name="Inspect Repository Evidence",
            description=(
                "Read-only, snapshot-bound inspection of repository manifests, AST symbols, call graphs, "
                "cross-layer contracts, and static findings using RepoLens AgentToolRegistry."
            ),
            tags=["mcp", "evidence", "repository-graph", "read-only"],
            examples=[
                '{"skill_id": "inspect-repository-evidence", "scan_id": "<uuid>", "tool": "search_symbol", "arguments": {"query": "login", "match_mode": "prefix"}}',
                '{"skill_id": "inspect-repository-evidence", "scan_id": "<uuid>", "query": "authentication session flow"}',
            ],
            input_modes=["application/json", "text/plain"],
            output_modes=["application/json", "text/plain"],
        ),
        a2a_types.AgentSkill(
            id="verify-finding-claims",
            name="Verify Finding Claims",
            description=(
                "Inspect persisted atomic claims and source anchors for a tenant-owned finding and verify "
                "whether evidence supports CONFIRMED status or requires abstention."
            ),
            tags=["verifier", "evidence-grounding", "abstention"],
            examples=[
                '{"skill_id": "verify-finding-claims", "finding_id": "<uuid>"}',
            ],
            input_modes=["application/json", "text/plain"],
            output_modes=["application/json", "text/plain"],
        ),
        a2a_types.AgentSkill(
            id="analyze-repository",
            name="Analyze Repository",
            description=(
                "Queue and run a passive, read-only multi-agent repository security, architecture, integration, "
                "and bug analysis workflow through RepoLens durable execution."
            ),
            tags=["scan", "langgraph", "security", "architecture", "bugs"],
            examples=[
                '{"skill_id": "analyze-repository", "repository_url": "https://github.com/org/repo", "branch": "main"}',
            ],
            input_modes=["application/json", "text/plain"],
            output_modes=["application/json", "text/plain"],
        ),
        a2a_types.AgentSkill(
            id="analyze-pull-request-impact",
            name="Analyze Pull Request Impact",
            description=(
                "Evaluate structural AST diffs and cross-layer dependency blast radius for a pull request "
                "or base/head commit pair without performing external GitHub writes."
            ),
            tags=["pull-request", "change-analysis", "blast-radius", "diff"],
            examples=[
                '{"skill_id": "analyze-pull-request-impact", "repository_url": "https://github.com/org/repo", "pr_number": 42}',
            ],
            input_modes=["application/json", "text/plain"],
            output_modes=["application/json", "text/plain"],
        ),
        a2a_types.AgentSkill(
            id="propose-remediation-plan",
            name="Propose Remediation Plan",
            description=(
                "Generate an evidence-grounded fix plan or verified candidate patch for a confirmed finding "
                "and pause at a mandatory human-in-the-loop approval boundary."
            ),
            tags=["remediation", "fix-plan", "patch-verification", "human-in-the-loop"],
            examples=[
                '{"skill_id": "propose-remediation-plan", "finding_id": "<uuid>", "mode": "fix_plan"}',
            ],
            input_modes=["application/json", "text/plain"],
            output_modes=["application/json", "text/plain"],
        ),
    ]


def build_repolens_agent_card(
    base_url: str,
    *,
    settings: Settings | None = None,
    include_extended_details: bool = False,
    tenant_id: str | None = None,
) -> a2a_types.AgentCard:
    """Build the standards-compliant public or extended A2A AgentCard for RepoLens."""
    cfg = settings or get_settings()
    origin = resolve_a2a_base_url(base_url, cfg)
    api_prefix = "/" + cfg.API_V1_STR.strip("/")
    a2a_base = f"{origin}{api_prefix}/a2a"

    interfaces = [
        a2a_types.AgentInterface(
            url=a2a_base,
            protocol_binding="JSONRPC",
            protocol_version="1.0",
        ),
        a2a_types.AgentInterface(
            url=a2a_base,
            protocol_binding="HTTP+JSON",
            protocol_version="1.0",
        ),
    ]

    extensions: list[a2a_types.AgentExtension] = []
    if include_extended_details:
        extensions.append(
            a2a_types.AgentExtension(
                uri="urn:repolens:a2a:execution-contract:v1",
                description="RepoLens fail-closed repository confinement and evidence-grounding contract",
                required=False,
                params=dict_to_struct(
                    {
                        "ai_execution_mode": cfg.AI_EXECUTION_MODE,
                        "read_only_repo_confinement": True,
                        "human_approval_required_for_patches": True,
                        "github_writes_enabled_by_a2a": False,
                        "supported_read_only_tools": sorted(MCP_AGENT_TOOL_ALLOWLIST),
                        "tenant_bound": bool(tenant_id),
                    }
                ),
            )
        )

    security_schemes = {
        "bearerAuth": a2a_types.SecurityScheme(
            http_auth_security_scheme=a2a_types.HTTPAuthSecurityScheme(
                description=(
                    f"Opaque RepoLens session bearer token obtained from POST {api_prefix}/auth/a2a-token"
                ),
                scheme="bearer",
                bearer_format="opaque-session-token",
            )
        )
    }
    security_requirements = [
        a2a_types.SecurityRequirement(
            schemes={"bearerAuth": a2a_types.StringList(list=[])}
        )
    ]

    return a2a_types.AgentCard(
        name="RepoLens Repository Intelligence Agent",
        description=(
            "Evidence-first software engineering, security analysis, cross-layer contract verification, "
            "PR blast-radius intelligence, and HITL-guarded remediation agent."
        ),
        version=cfg.VERSION,
        provider=a2a_types.AgentProvider(
            organization="RepoLens",
            url=origin,
        ),
        documentation_url=f"{origin}{api_prefix}/docs" if cfg.ENABLE_API_DOCS else origin,
        supported_interfaces=interfaces,
        capabilities=a2a_types.AgentCapabilities(
            streaming=True,
            push_notifications=False,
            extended_agent_card=True,
            extensions=extensions,
        ),
        security_schemes=security_schemes,
        security_requirements=security_requirements,
        default_input_modes=["application/json", "text/plain"],
        default_output_modes=["application/json", "text/plain"],
        skills=build_repolens_skills(),
    )


__all__ = [
    "build_repolens_agent_card",
    "build_repolens_skills",
    "resolve_a2a_base_url",
]
