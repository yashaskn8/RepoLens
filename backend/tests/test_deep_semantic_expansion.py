"""Deep semantic intelligence expansion tests: non-circular behavioral oracles,
cross-mechanism transfer corpus outside WealthGenie, symbolic env-route resolution,
unit representation mismatches, and compositional chat query reasoning.
"""

from __future__ import annotations

import ast
import inspect

from app.agent_runtime import behavioral_verifier as bv
from app.agent_runtime.cross_language_contracts import analyze_cross_language_contracts
from app.agent_runtime.domain_contracts import (
    analyze_fallback_and_enum_contracts,
    detect_silent_invalid_input_drops,
    detect_unit_representation_mismatches,
)
from app.services.causal_investigation import (
    CausalInvestigation,
    Hypothesis,
    InvestigationCoverage,
    SourceReference,
)
from app.services.repository_chat import investigation_answer, route_question


def _parse_py(files: dict[str, str]) -> dict[str, ast.Module]:
    return {p: ast.parse(src) for p, src in files.items()}


def test_behavioral_verifier_is_strictly_non_circular():
    """Architectural invariant: behavioral_verifier must NEVER import or call any static detector."""
    src = inspect.getsource(bv)
    for forbidden in ("semantic_core", "javascript_correctness", "domain_contracts", "javascript_semantic_defects", "detect_"):
        assert forbidden not in src, f"Circular dependency detected in behavioral_verifier: {forbidden}"

    r_fd = bv.verify_fd_ownership_behavior(fd_var="fd", has_fdopen_with=True, has_unconditional_except_close=True)
    assert r_fd.verifier_independent is True
    assert r_fd.baseline_failed is True and r_fd.intervened_failed is False
    assert r_fd.counterexample["raised"] == "OSError(EBADF=9)"

    r_tf = bv.verify_try_finally_behavior(
        language="javascript", abrupt_kind="throw", has_catch_recovery=True,
        stale_flag_name="committed", bypassed_cleanup_call="clearInterval",
    )
    assert r_tf.verifier_independent is True
    assert r_tf.baseline_failed is True and r_tf.intervened_failed is False
    assert r_tf.secondary_checks["secondary_flag_sync_clears_stale"] is True
    assert r_tf.secondary_checks["secondary_flag_sync_still_masks_try_error"] is True
    assert r_tf.secondary_checks["trace_if_cleanup_succeeds"]["defect_triggers"] is False


def test_unfamiliar_domain_fallback_enum_divergence_and_safe_controls():
    """Transfer test (completely outside WealthGenie): payment gateway + logistics shipping contracts."""
    js_buggy = {
        "payments/contract.js": (
            "javascript",
            b"const SETTLEMENT_TIERS = new Set(['INSTANT', 'NEXT_DAY', 'WIRE']);\n"
            b"export function normalizeSettlement(resp) {\n"
            b"  if (!resp || !SETTLEMENT_TIERS.has(resp.primary_tier) || !SETTLEMENT_TIERS.has(resp.backup_tier)) return null;\n"
            b"  if (Object.keys(resp.fee_map).length !== SETTLEMENT_TIERS.size) return null;\n"
            b"  return resp;\n"
            b"}\n",
        ),
        "payments/gatewayClient.js": (
            "javascript",
            b"import { normalizeSettlement } from './contract.js';\n"
            b"export function getOfflineSettlementFallback(amount) {\n"
            b"  let primary_tier = 'LEGACY_ACH';\n"
            b"  let backup_tier = 'WIRE';\n"
            b"  const fee_map = { [primary_tier]: 0.5, [backup_tier]: 1.0 };\n"
            b"  return { primary_tier, backup_tier, fee_map, fallback: true };\n"
            b"}\n",
        ),
    }
    exps = analyze_fallback_and_enum_contracts({}, js_buggy)
    assert len(exps) == 1
    e = exps[0]
    assert e.defect_code == "FALLBACK_CONTRACT_ENUM_DIVERGENCE"
    assert e.triggering_condition["out_of_domain_values"] == ["LEGACY_ACH"]
    assert e.triggering_condition["emitted_keyset_size"] == 2
    assert e.triggering_condition["required_keyset_size"] == 3
    assert e.root_cause["counterfactual"]["oracle_model"] == "FINITE_SET_CONTRACT_ORACLE"
    assert e.root_cause["counterfactual"]["verifier_independent"] is True

    # Python cross-module Pydantic contract vs fallback
    py_buggy = _parse_py({
        "shipping/schemas.py": (
            "from pydantic import BaseModel, model_validator\n"
            "ALLOWED_CARRIERS = {'UPS', 'FEDEX', 'DHL'}\n"
            "class QuoteResponse(BaseModel):\n"
            "    primary_carrier: str\n"
            "    backup_carrier: str\n"
            "    @model_validator(mode='after')\n"
            "    def _check(self):\n"
            "        if not set([self.primary_carrier, self.backup_carrier]).issubset(ALLOWED_CARRIERS):\n"
            "            raise ValueError('bad carrier')\n"
            "        return self\n"
        ),
        "shipping/fallback.py": (
            "def offline_quote_fallback():\n"
            "    return {'primary_carrier': 'USPS', 'backup_carrier': 'DHL', 'fallback': True}\n"
        ),
    })
    py_exps = analyze_fallback_and_enum_contracts(py_buggy, {})
    assert len(py_exps) == 1
    assert py_exps[0].triggering_condition["out_of_domain_values"] == ["USPS"]

    # Deceptive safe control: fallback strictly stays inside SETTLEMENT_TIERS and emits all 3 keys -> 0 FP!
    js_safe = {
        "payments/contract.js": js_buggy["payments/contract.js"],
        "payments/safeGateway.js": (
            "javascript",
            b"import { normalizeSettlement } from './contract.js';\n"
            b"export function getSafeFallback() {\n"
            b"  let primary_tier = 'INSTANT';\n"
            b"  let backup_tier = 'WIRE';\n"
            b"  const fee_map = { INSTANT: 0.5, NEXT_DAY: 0.2, WIRE: 1.0 };\n"
            b"  return { primary_tier, backup_tier, fee_map, fallback: true };\n"
            b"}\n",
        ),
    }
    assert analyze_fallback_and_enum_contracts({}, js_safe) == []


def test_unfamiliar_domain_silent_invalid_input_drop_and_safe_controls():
    """Transfer test (completely outside WealthGenie): energy telemetry (JS) & actuarial yield (Python)."""
    js_buggy = {
        "telemetry/energyIntegrator.js": (
            "javascript",
            b"export function computeTotalKwh(samples) {\n"
            b"  const buckets = new Map();\n"
            b"  for (const s of samples) {\n"
            b"    const ts = Number(s.timestamp);\n"
            b"    if (!Number.isFinite(ts)) {\n"
            b"      return { total: 0, error: 'Invalid sample timestamp' };\n"
            b"    }\n"
            b"    const watts = Number(s.watts);\n"
            b"    if (Number.isFinite(watts)) {\n"
            b"      buckets.set(ts, (buckets.get(ts) || 0) + watts);\n"
            b"    }\n"
            b"  }\n"
            b"  return { total: Array.from(buckets.values()).reduce((a, b) => a + b, 0) };\n"
            b"}\n",
        ),
    }
    exps_js = detect_silent_invalid_input_drops({}, js_buggy)
    assert len(exps_js) == 1
    assert exps_js[0].defect_code == "SILENT_INVALID_INPUT_DROP"
    assert exps_js[0].triggering_condition["dropped_field"] == "watts"
    assert exps_js[0].root_cause["counterfactual"]["oracle_model"] == "SILENT_INPUT_DROP_INVARIANT_ORACLE"

    py_buggy = _parse_py({
        "actuarial/yield_calc.py": (
            "import math\n"
            "def compute_weighted_yield(rows):\n"
            "    total = 0.0\n"
            "    for row in rows:\n"
            "        if not math.isfinite(row['rate']):\n"
            "            raise ValueError('Invalid rate')\n"
            "        weight = row['weight']\n"
            "        if math.isfinite(weight):\n"
            "            total += weight * row['rate']\n"
            "    return total\n"
        ),
    })
    exps_py = detect_silent_invalid_input_drops(py_buggy, {})
    assert len(exps_py) == 1
    assert exps_py[0].triggering_condition["dropped_field"] == "weight"

    # Deceptive safe controls: explicit else error, explicit skipped counter, explicit filter helper -> 0 FP!
    js_safe = {
        "telemetry/safeIntegrator.js": (
            "javascript",
            b"export function computeStrictKwh(samples) {\n"
            b"  const buckets = new Map();\n"
            b"  for (const s of samples) {\n"
            b"    const watts = Number(s.watts);\n"
            b"    if (Number.isFinite(watts)) { buckets.set(s.ts, watts); }\n"
            b"    else { return { error: 'Invalid watts' }; }\n"
            b"  }\n"
            b"  return { total: 0 };\n"
            b"}\n"
            b"export function computeTrackedKwh(samples) {\n"
            b"  let total = 0; let skippedCount = 0;\n"
            b"  for (const s of samples) {\n"
            b"    if (!Number.isFinite(s.ts)) return { error: 'bad ts' };\n"
            b"    if (Number.isFinite(s.watts)) { total += s.watts; }\n"
            b"    if (!Number.isFinite(s.watts)) { skippedCount++; }\n"
            b"  }\n"
            b"  return { total, skippedCount };\n"
            b"}\n"
            b"export function filterFiniteReadings(samples) {\n"
            b"  const out = [];\n"
            b"  for (const s of samples) { if (Number.isFinite(s.watts)) { out.push(s.watts); } }\n"
            b"  return out;\n"
            b"}\n",
        ),
    }
    assert detect_silent_invalid_input_drops({}, js_safe) == []


def test_symbolic_env_endpoint_and_imported_payload_builder_resolution():
    """Resolves `process.env.X || '/route'` + ternary slash normalization + imported payload builder."""
    py_mods = _parse_py({
        "underwriting/api.py": (
            "from pydantic import BaseModel\n"
            "class UnderwriteRequest(BaseModel):\n"
            "    applicant_id: str\n"
            "    income_annual: float\n"
            "    credit_score: int\n"
            "@app.post('/v2/underwrite')\n"
            "async def underwrite(req: UnderwriteRequest):\n"
            "    return {'approved': True}\n"
        ),
    })
    js_sources = {
        "web/builder.js": (
            "javascript",
            b"export function buildUnderwritePayload(u) {\n"
            b"  const req = { applicant_id: u.id, income_annual: u.inc };\n"
            b"  return req;\n"
            b"}\n",
        ),
        "web/client.js": (
            "javascript",
            b"import axios from 'axios';\n"
            b"import { buildUnderwritePayload } from './builder.js';\n"
            b"export async function submit(u, opaqueUrl) {\n"
            b"  const base = 'http://localhost:9000';\n"
            b"  const ep = process.env.UNDERWRITE_ENDPOINT || '/v2/underwrite';\n"
            b"  const normalized = ep.startsWith('/') ? ep : `/${ep}`;\n"
            b"  const payload = buildUnderwritePayload(u);\n"
            b"  await axios.post(`${base}${normalized}`, payload);\n"
            b"  await axios.post(opaqueUrl, payload);\n"
            b"}\n",
        ),
    }
    exps, unresolved = analyze_cross_language_contracts(py_mods, js_sources)
    assert len(exps) == 1
    assert exps[0].defect_code == "CROSS_LANGUAGE_MISSING_REQUIRED_FIELD"
    assert exps[0].triggering_condition["missing_required_fields"] == ["credit_score"]
    # Opaque parameter stays truthfully unresolved!
    assert any(u["reason"] == "DYNAMIC_URL_UNRESOLVED" and u["line"] == 9 for u in unresolved)


def test_unit_representation_mismatch_and_safe_control():
    ws_buggy = _parse_py({
        "watchdog.py": (
            "def schedule_watchdog(timeout_seconds: float):\n"
            "    return timeout_seconds\n"
        ),
        "controller.py": (
            "from watchdog import schedule_watchdog\n"
            "def arm_device(timeout_ms: int):\n"
            "    return schedule_watchdog(timeout_ms)\n"
        ),
    })
    exps = detect_unit_representation_mismatches(ws_buggy)
    assert len(exps) == 1
    assert exps[0].defect_code == "UNIT_REPRESENTATION_MISMATCH"
    assert exps[0].triggering_condition["scale_factor"] == 0.001
    assert exps[0].root_cause["counterfactual"]["oracle_model"] == "UNIT_DIMENSIONAL_ORACLE"

    ws_safe = _parse_py({
        "watchdog.py": "def schedule_watchdog(timeout_seconds: float):\n    return timeout_seconds\n",
        "controller.py": "from watchdog import schedule_watchdog\ndef arm_device(timeout_ms: int):\n    return schedule_watchdog(timeout_ms / 1000.0)\n",
    })
    assert detect_unit_representation_mismatches(ws_safe) == []


def test_compositional_chat_reasoner_handles_comparisons_whatif_provenance_and_entity_targeting():
    prev = {"intent": "critical_review", "review_focus": "overview", "anchor": "", "finding_id": "", "investigation_job_id": "job-9"}
    ref_p = SourceReference(path="server/routes/profile.js", blob="a" * 40, projection="p" * 40, sha256="1" * 64, language="javascript", start=390, end=390, symbol="module")
    ref_g = SourceReference(path="server/routes/goals.js", blob="b" * 40, projection="p" * 40, sha256="2" * 64, language="javascript", start=525, end=525, symbol="persistGoalWithSourceState")
    ref_m = SourceReference(path="server/services/mlClient.js", blob="c" * 40, projection="p" * 40, sha256="3" * 64, language="javascript", start=93, end=93, symbol="getRuleBasedFallback")

    bvr_p = bv.verify_try_finally_behavior(
        language="javascript", abrupt_kind="throw", has_catch_recovery=True,
        stale_flag_name="transactionCommitted", bypassed_cleanup_call="clearInterval",
    ).to_counterfactual_dict()
    bvr_g = bv.verify_try_finally_behavior(language="javascript", abrupt_kind="throw").to_counterfactual_dict()
    bvr_m = bv.verify_finite_set_contract_behavior(
        producer_name="server/services/mlClient.js:getRuleBasedFallback",
        validator_name="ml-service/schemas.py:PredictResponse",
        declared_domain={"Equity_MF", "ELSS", "ETF", "Debt_MF", "FD", "RBI_Bond"},
        emitted_values={"Liquid_MF", "FD", "Debt_MF"},
        emitted_keyset_size=3, required_keyset_exact=True,
    ).to_counterfactual_dict()

    report = CausalInvestigation(
        investigation_id="inv-9",
        revision="f" * 40,
        status="CONDITIONAL",
        evidence=[ref_p, ref_g, ref_m],
        hypotheses=[
            Hypothesis(
                code="FINALLY_EXCEPTION_MASKING", location=ref_p, state="CONDITIONAL", function="module",
                condition="profile.js stale flag throws in finally and skips clearInterval.",
                witness={
                    "stale_recovery_flag": "transactionCommitted", "catch_line": 383,
                    "bypassed_cleanup_call": "clearInterval", "bypassed_cleanup_line": 397,
                    "causal_explanation": {
                        "observable_symptom": "Aborts committed replay and bypasses clearInterval",
                        "violated_invariant": "finally must not throw over committed recovery",
                        "contract_authority": "PROVEN_REQUIREMENT",
                        "root_cause": {"path": "server/routes/profile.js", "line": 383, "distinct_from_failure_site": True, "causality_class": "NECESSARY", "counterfactual": bvr_p},
                        "propagation_chain": [
                            {"role": "ORIGIN", "path": "server/routes/profile.js", "line": 383, "fact": "catch omits transactionCommitted = true"},
                            {"role": "FAILURE_SITE", "path": "server/routes/profile.js", "line": 390, "fact": "finally throws on !transactionCommitted"},
                            {"role": "CONSEQUENCE", "path": "server/routes/profile.js", "line": 397, "fact": "clearInterval is bypassed"},
                        ],
                    },
                },
            ),
            Hypothesis(
                code="FINALLY_EXCEPTION_MASKING", location=ref_g, state="CONDITIONAL", function="persistGoalWithSourceState",
                condition="goals.js finally throw masks primary error.",
                witness={
                    "causal_explanation": {
                        "observable_symptom": "Masks primary transaction error",
                        "violated_invariant": "finally must preserve primary exception",
                        "contract_authority": "PROVEN_REQUIREMENT",
                        "root_cause": {"path": "server/routes/goals.js", "line": 525, "distinct_from_failure_site": False, "causality_class": "NECESSARY", "counterfactual": bvr_g},
                        "propagation_chain": [{"role": "FAILURE_SITE", "path": "server/routes/goals.js", "line": 525, "fact": "finally throws"}],
                    },
                },
            ),
            Hypothesis(
                code="FALLBACK_CONTRACT_ENUM_DIVERGENCE", location=ref_m, state="CONDITIONAL", function="getRuleBasedFallback",
                condition="mlClient.js fallback emits Liquid_MF outside declared classes.",
                witness={
                    "causal_explanation": {
                        "observable_symptom": "Fallback emits out-of-contract classes ['Liquid_MF']",
                        "violated_invariant": "Fallback must emit declared target classes",
                        "contract_authority": "PROVEN_REQUIREMENT",
                        "root_cause": {"path": "server/services/mlClient.js", "line": 93, "distinct_from_failure_site": False, "causality_class": "NECESSARY_AND_SUFFICIENT", "counterfactual": bvr_m},
                        "propagation_chain": [{"role": "ORIGIN", "path": "server/services/mlClient.js", "line": 93, "fact": "emits Liquid_MF"}],
                    },
                },
            ),
        ],
        coverage=InvestigationCoverage(scope="repository", eligible_files=857, screened_files=856, dispatched_files=72, verified_files=72, pending_files=785),
    )

    q_cmp = "Compare the failure in profile.js with goals.js — why is one worse than the other?"
    r_cmp = route_question(q_cmp, prev)
    assert r_cmp["review_focus"] == "reasoned"
    a_cmp = investigation_answer(report, r_cmp["review_focus"], question=q_cmp)
    assert a_cmp["title"] == "Comparative causal analysis"
    assert "profile.js" in a_cmp["markdown"] and "goals.js" in a_cmp["markdown"] and "clearInterval" in a_cmp["markdown"]

    q_ok = "If session.endSession() succeeds without throwing, can the bug in profile.js still trigger?"
    r_ok = route_question(q_ok, prev)
    assert r_ok["review_focus"] == "reasoned"
    a_ok = investigation_answer(report, r_ok["review_focus"], question=q_ok)
    assert "No — if cleanup succeeds without throwing" in a_ok["markdown"]

    q_hb = "What happens to the heartbeat timer in profile.js if committedReplay succeeds and endSession() throws?"
    r_hb = route_question(q_hb, prev)
    a_hb = investigation_answer(report, r_hb["review_focus"], question=q_hb)
    assert "clearInterval" in a_hb["markdown"] and "397" in a_hb["markdown"]

    q_prov = "Which of these findings actually ran an independent behavioral oracle versus static analysis only?"
    r_prov = route_question(q_prov, prev)
    a_prov = investigation_answer(report, r_prov["review_focus"], question=q_prov)
    assert a_prov["title"] == "Verification provenance and oracle audit"
    assert "FINITE_SET_CONTRACT_ORACLE" in a_prov["markdown"]
    assert "ECMASCRIPT_TRY_FINALLY_OPERATIONAL_SEMANTICS" in a_prov["markdown"]

    q_ml = "Does mlClient.js agree with the Python ML schema when the circuit breaker opens?"
    r_ml = route_question(q_ml, prev)
    a_ml = investigation_answer(report, r_ml["review_focus"], question=q_ml)
    assert "mlClient.js" in a_ml["markdown"] and "Liquid_MF" in a_ml["markdown"]
