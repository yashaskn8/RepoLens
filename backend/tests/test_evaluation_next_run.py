"""Next-run readiness and local smoke must not bypass candidate policy."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.evaluation.campaign import local_smoke, preflight
from app.evaluation.system import cli
from app.llm.evaluation_route import apply_evaluation_model_route
from app.llm.types import LLMProvider, ModelCapability, LLMResponse
from app.schemas.metadata import ModelExecutionMetadata


def test_full_readiness_rejects_capability_warnings_before_graph(monkeypatch, capsys):
    monkeypatch.setattr(preflight, "run_campaign_preflight", lambda _arms: SimpleNamespace(
        candidate_readiness=[SimpleNamespace(
            status="READY_WITH_CAPABILITY_WARNINGS",
            capability_gaps=["REPOSITORY_ANALYSIS"],
        )],
    ))
    async def forbidden(**kwargs):
        raise AssertionError("graph must not execute")
    monkeypatch.setattr(cli, "run_full_analysis_evaluation", forbidden)
    assert cli.main([
        "run", "--scope", "full-analysis", "--mode", "live", "--allow-live",
        "--provider", "ollama", "--model", "local", "--require-full-capabilities",
    ]) == 2
    assert "REPOSITORY_ANALYSIS" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_local_smoke_requires_explicit_live_permission():
    with pytest.raises(ValueError, match="allow-live"):
        await local_smoke.run_local_smoke("local")


@pytest.mark.parametrize(("primary_gaps", "verifier_gaps", "verifier_status", "enters_graph"), [
    (["VERIFICATION"], ["CODE_REASONING"], "READY_WITH_CAPABILITY_WARNINGS", True),
    (["VERIFICATION"], ["VERIFICATION"], "READY_WITH_CAPABILITY_WARNINGS", False),
    (["VERIFICATION"], [], "NO_STRUCTURED_OUTPUT", False),
    (["CODE_REASONING", "VERIFICATION"], [], "READY", False),
])
def test_pinned_full_analysis_assigns_required_verification_only_to_the_explicit_verifier(
    monkeypatch, primary_gaps, verifier_gaps, verifier_status, enters_graph,
):
    verifier = SimpleNamespace(
        status=verifier_status, capability_gaps=verifier_gaps, registry_enabled=True,
        structured_output=verifier_status != "NO_STRUCTURED_OUTPUT", credential_configured=True,
    )

    def ready(arms):
        assert arms == [("candidate", "nvidia", "primary"), ("verifier", "groq", "verifier")]
        return SimpleNamespace(candidate_readiness=[
            SimpleNamespace(status="READY_WITH_CAPABILITY_WARNINGS", capability_gaps=primary_gaps),
            verifier,
        ])

    report = SimpleNamespace(
        execution_status=SimpleNamespace(value="COMPLETED"), metrics=SimpleNamespace(failed_trials=0),
        model_dump=lambda **_: {},
    )
    run = AsyncMock(return_value=report)
    monkeypatch.setattr(preflight, "run_campaign_preflight", ready)
    monkeypatch.setattr(cli, "run_full_analysis_evaluation", run)
    exit_code = cli.main([
        "run", "--scope", "full-analysis", "--mode", "live", "--allow-live",
        "--provider", "nvidia", "--model", "primary", "--require-full-capabilities",
        "--verifier-provider", "groq", "--verifier-model", "verifier",
    ])
    assert exit_code == (0 if enters_graph else 2)
    assert run.await_count == int(enters_graph)
    if enters_graph:
        assert run.await_args.kwargs["verifier_provider"] == "groq"
        assert run.await_args.kwargs["verifier_model"] == "verifier"


@pytest.mark.asyncio
async def test_local_smoke_rejects_unregistered_identity(monkeypatch):
    monkeypatch.setattr(local_smoke, "get_settings", lambda: SimpleNamespace(
        LOCAL_LLM_ENABLED=True, OLLAMA_MODEL="local",
    ))
    with pytest.raises(ValueError, match="configured local model"):
        await local_smoke.run_local_smoke("other", allow_live=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("response_model,expected_status", [("local", "PASSED"), ("other", "FAILED")])
async def test_local_smoke_pins_one_permitted_request(monkeypatch, response_model, expected_status):
    monkeypatch.setattr(local_smoke, "get_settings", lambda: SimpleNamespace(
        LOCAL_LLM_ENABLED=True, OLLAMA_MODEL="local", OLLAMA_TIMEOUT=60,
    ))
    spec = SimpleNamespace(
        enabled=True, max_output_tokens=2048, context_window_tokens=8192,
        supports=lambda capability: capability == ModelCapability.STRUCTURED_EXTRACTION,
    )
    async def generate(request):
        routed = apply_evaluation_model_route(request)
        assert routed.provider == LLMProvider.OLLAMA
        assert routed.model == "local"
        assert routed.capability == ModelCapability.STRUCTURED_EXTRACTION
        assert routed.budget.max_ai_calls == 1
        assert not routed.allow_escalation
        assert routed.cache_mode == "disabled"
        return LLMResponse(
            provider=LLMProvider.OLLAMA, model=response_model,
            content='{"color":"blue","count":3}',
            metadata=ModelExecutionMetadata(provider="ollama", model_name=response_model),
        )
    router = SimpleNamespace(
        _capability_gateway=SimpleNamespace(registry=SimpleNamespace(get=lambda *_: spec)),
        generate=AsyncMock(side_effect=generate),
    )
    monkeypatch.setattr(local_smoke, "get_llm_router", lambda: router)
    report = await local_smoke.run_local_smoke("local", allow_live=True)
    assert report["status"] == expected_status
    assert report["full_analysis_accuracy_measured"] is False
    assert router.generate.await_count == 1


def test_openrouter_nemotron_and_nvidia_verifier_readiness_and_budget_eligibility(monkeypatch):
    from app.core.config import get_settings
    from app.llm.budgets import REPOSITORY_VERIFICATION_BUDGET
    from app.llm.capabilities import ModelCapabilityRegistry, RoutingPolicy
    from app.llm.router import LLMRouter
    from app.llm.types import ModelCostTier

    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-openrouter-key")
    monkeypatch.setenv("NVIDIA_API_KEY", "synthetic-nvidia-key")
    get_settings.cache_clear()
    try:
        fresh_router = LLMRouter()
        monkeypatch.setattr(preflight, "get_llm_router", lambda: fresh_router)
        report = preflight.run_campaign_preflight([
            ("openrouter_nemotron", LLMProvider.OPENROUTER, "nvidia/nemotron-3-ultra-550b-a55b:free"),
            ("nvidia_verifier", LLMProvider.NVIDIA, "nvidia/nemotron-3-ultra-550b-a55b"),
        ])
        assert report.candidate_readiness[0].status == "READY"
        assert report.candidate_readiness[0].capability_gaps == []

        verifier = report.candidate_readiness[1]
        assert verifier.registry_enabled is True
        assert verifier.structured_output is True
        assert verifier.credential_configured is True
        assert "VERIFICATION" not in verifier.capability_gaps

        policy = RoutingPolicy(ModelCapabilityRegistry.from_settings(get_settings()))
        eligible_verifiers = policy.candidates(
            ModelCapability.VERIFICATION,
            max_cost_tier=REPOSITORY_VERIFICATION_BUDGET.max_escalation_tier or ModelCostTier.CHEAP,
            required_context_tokens=1,
            structured_output=True,
        )
        assert any(
            spec.provider == LLMProvider.NVIDIA and spec.model == "nvidia/nemotron-3-ultra-550b-a55b"
            for spec in eligible_verifiers
        )
    finally:
        get_settings.cache_clear()
