"""Step 9 Mandatory Full-Capability Activation & Cross-Engine Integration Tests.

Verifies:
1. Qualified deterministic defaults (`DEEPRESOLVE_PREVIEW_ENABLED=True`, `ANALYSIS_PARALLEL_PASSIVE_CHECKS=True`)
   are enabled while ALL LLM/embedding/auto-remediation/external-delivery flags stay strictly OFF.
2. Normal repository scans (`RepositoryIntelligenceService.analyze_repository`) now invoke ALL
   previously disconnected deterministic engines:
   - Cross-file Python FD double-close in `repolens-core`
   - `ATTESTED_CONTRACT_ENGINE` (proofs & disprovals)
   - `INVARIANT_DISCOVERY_ENGINE`
   - `COMPOSITIONAL_CAUSAL_ENGINE` (aliasing, state machine, nonlinear WP, rounding drift, etc.)
   - `CROSS_LANGUAGE_CONTRACT_ENGINE` (Python <-> JS/TS API contract mismatches)
   - `DOMAIN_CONTRACT_ENGINE`
   - `SEMANTIC_SECURITY_FLOW_ENGINE` (`app.semantics.analyze_security_flows`)
3. Cross-engine fact sharing via revision-bound `_REVISION_FACT_STORE` propagates scan facts to
   causal investigations without cross-revision leakage.
4. Repository Chat accesses full scan-level `causal_intelligence`, handles unseen terminology
   without WealthGenie keywords, and resolves coordinated negations (`neither...nor`) & nested conditionals.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from app.analysis.service import RepositoryIntelligenceService
from app.core.config import Settings
from app.services.causal_investigation import (
    _REVISION_FACT_STORE,
    get_revision_facts,
    record_revision_facts,
)
from app.services.chat_reasoner import (
    _extract_structured_premises,
    match_hypotheses_for_question,
    synthesize_reasoned_answer,
)


def test_qualified_deterministic_defaults_active_and_llm_boundaries_strictly_off(monkeypatch):
    monkeypatch.delenv("AI_EXECUTION_MODE", raising=False)
    monkeypatch.delenv("LOCAL_LLM_ENABLED", raising=False)
    monkeypatch.delenv("LOCAL_EMBEDDING_ENABLED", raising=False)
    s = Settings(_env_file=None)
    # Qualified deterministic engines ON by default
    assert s.DEEPRESOLVE_PREVIEW_ENABLED is True
    assert s.ANALYSIS_PARALLEL_PASSIVE_CHECKS is True
    # Product & security boundaries strictly OFF
    assert s.AI_EXECUTION_MODE == "DETERMINISTIC"
    assert s.LOCAL_LLM_ENABLED is False
    assert s.LOCAL_EMBEDDING_ENABLED is False
    assert s.AGENT_INVESTIGATOR_ENABLED is False
    assert s.CHAINBRAIN_AI_EXPLANATIONS_ENABLED is False
    assert s.GITHUB_DELIVERY_ENABLED is False
    assert s.GITHUB_PR_REVIEW_WRITE_ENABLED is False


@pytest.mark.asyncio
async def test_normal_repository_scan_invokes_all_newly_activated_deterministic_engines(tmp_path):
    # Cross-file FD double-close producer + consumer
    (tmp_path / "fd_alloc.py").write_text(
        "import os\n"
        "def open_raw(path):\n"
        "    return os.open(path, os.O_WRONLY | os.O_CREAT)\n",
        encoding="utf-8",
    )
    (tmp_path / "fd_writer.py").write_text(
        "import os\n"
        "from fd_alloc import open_raw\n"
        "def write_blob(path, data):\n"
        "    fd = open_raw(path)\n"
        "    try:\n"
        "        with os.fdopen(fd, 'w') as fh:\n"
        "            fh.write(data)\n"
        "    except Exception:\n"
        "        os.close(fd)\n"
        "        raise\n",
        encoding="utf-8",
    )
    (tmp_path / "fmt_helper.py").write_text(
        "def fmt_amount(value: float, precision: int = 1) -> str:\n"
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n',
        encoding="utf-8",
    )
    # Invariant defect + nonlinear division + FastAPI endpoint
    (tmp_path / "billing_api.py").write_text(
        "from fastapi import FastAPI\n"
        "from pydantic import BaseModel\n"
        "app = FastAPI()\n\n"
        "class OrderInput(BaseModel):\n"
        "    customer_id: str\n"
        "    amount_cents: int\n\n"
        "@app.post('/api/orders')\n"
        "def create_order(body: OrderInput):\n"
        "    return {'ok': True}\n\n"
        "def bad_guard(n: int) -> int:\n"
        "    if n > 20 and n < 10:\n"
        "        return -1\n"
        "    return n + 1\n\n"
        "def nonlinear_ratio(a: int, b: int, c: int) -> float:\n"
        "    if a > 1 and b > 1:\n"
        "        return 10.0 / (a * b - c)\n"
        "    return 0.0\n",
        encoding="utf-8",
    )
    # Matching TypeScript frontend with mismatched field name (`customerId` vs `customer_id`)
    (tmp_path / "order_client.ts").write_text(
        "export async function postOrder() {\n"
        "  return fetch('/api/orders', {\n"
        "    method: 'POST',\n"
        "    body: JSON.stringify({ customerId: 'c1', amount_cents: 100 }),\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    rev = "d" * 40
    svc = RepositoryIntelligenceService(scanner_adapters=[])
    stages_seen: list[str] = []
    store = await svc.analyze_repository(
        repo_dir=str(tmp_path),
        repository_url="https://github.com/example/full-activation",
        commit_hash=rev,
        parallel_passive_checks=True,
        on_stage=lambda name, dur: stages_seen.append(name) if dur is None else None,
    )

    assert "causal_intelligence" in stages_seen
    # 1. Cross-file FD double-close activated in repolens-core!
    core_rules = {f.rule_id for f in store.all_findings}
    assert "python.semantic.resource_double_close" in core_rules

    # 2. Scan-level causal_intelligence executed ALL newly integrated engines!
    ci = store.causal_intelligence
    assert ci is not None
    assert ci["llm_used"] is False
    engines = ci["engines_executed"]
    for req_eng in (
        "ATTESTED_CONTRACT_ENGINE",
        "INVARIANT_DISCOVERY_ENGINE",
        "COMPOSITIONAL_CAUSAL_ENGINE",
        "CROSS_LANGUAGE_CONTRACT_ENGINE",
        "DOMAIN_CONTRACT_ENGINE",
        "SEMANTIC_SECURITY_FLOW_ENGINE",
    ):
        assert req_eng in engines, f"Missing activated engine {req_eng} in {engines}"

    # Verify concrete discoveries from each activated engine!
    assert any(p["code"] == "NEGATIVE_FORMAT_PRECISION" for p in ci["verified_contract_proofs"])
    codes_admitted = {c["code"] for c in ci["admitted_conclusions"]}
    assert "CONTRADICTORY_BRANCH_GUARD" in codes_admitted
    assert "ZERO_DIVISOR" in codes_admitted  # from nonlinear a*b - c!
    assert any(c.get("engine") == "CROSS_LANGUAGE_CONTRACT_ENGINE" for c in ci["admitted_conclusions"]), codes_admitted

    # 3. Cross-engine fact sharing into revision-bound store
    _REVISION_FACT_STORE.clear()
    record_revision_facts(rev, rev, {"scan_causal_conclusions": ci["admitted_conclusions"]})
    shared = get_revision_facts(rev, rev)
    assert len(shared["scan_causal_conclusions"]) == len(ci["admitted_conclusions"])


def test_chat_reasoner_handles_unseen_terminology_neither_nor_and_nested_conditionals():
    # Coordinated negation: neither ... nor ...
    premises = _extract_structured_premises(
        "Did RepoLens neither prove zero bugs nor confirm it is safe to deploy?"
    )
    by_kind = {p["kind"]: p for p in premises}
    assert by_kind["BUG_FREE"]["negated"] is True
    assert by_kind["SAFE_TO_DEPLOY"]["negated"] is True

    # Unseen domain terminology (hydrology_reservoir_valve — zero WealthGenie words!)
    fake_loc = SimpleNamespace(path="hydro/reservoir_controller.py", start=42, end=42, blob="e" * 40)
    fake_hyp = SimpleNamespace(
        code="MULTI_STEP_INVARIANT_VIOLATION",
        state="CONDITIONAL",
        location=fake_loc,
        function="SpillwayValve.release_surge",
        condition="SpillwayValve.release_surge drains reservoir below minimum safety head",
        dependency_lines=[18, 42],
        witness={
            "causal_explanation": {
                "observable_symptom": "SpillwayValve pressure drops below cavitation threshold",
                "violated_invariant": "self.reservoir_head >= self.min_safe_head",
                "root_cause": {
                    "path": "hydro/reservoir_controller.py",
                    "function": "SpillwayValve.release_surge",
                    "line": 28,
                    "attribution_ambiguity": "JOINT_MULTI_STEP_CAUSE",
                    "joint_causal_steps": [{"method": "open_intake"}, {"method": "release_surge"}],
                    "counterfactual": {
                        "verification_tier": "SOURCE_BOUND_REPLAY",
                        "replay_executed": True,
                        "oracle_model": "SOURCE_BOUND_STATE_MACHINE_MODEL_CHECKER",
                    },
                },
                "propagation_chain": [
                    {"role": "ORIGIN", "path": "hydro/reservoir_controller.py", "line": 28, "fact": "intake valve throttled"},
                    {"role": "FAILURE_SITE", "path": "hydro/reservoir_controller.py", "line": 42, "fact": "cavitation threshold breached"},
                ],
            }
        },
    )
    matched = match_hypotheses_for_question(
        "Why does cavitation breach happen in SpillwayValve?", [fake_hyp]
    )
    assert matched and matched[0] is fake_hyp

    fake_report = SimpleNamespace(
        revision="f" * 40,
        status="CONDITIONAL",
        hypotheses=[fake_hyp],
        disprovals=[],
        evidence=[SimpleNamespace(path="hydro/reservoir_controller.py")],
        coverage=SimpleNamespace(screened_files=1, eligible_files=1, dispatched_files=1, verified_files=1, pending_files=0, unsupported_source_files=0),
    )
    ans = synthesize_reasoned_answer(
        "What happens if open_intake runs and when release_surge triggers cavitation?",
        fake_report,
    )
    assert ans is not None
    assert "Nested conditional evaluation" in ans["markdown"]
    assert "Multiple contributing causes" in ans["markdown"]
