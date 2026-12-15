"""Phase 4 Adversarial Causal Evidence & Proof Authority Tests.

Attacks malformed, forged, stale, incomplete, mis-tiered, single-witness-universal,
conditional-remediation, and contradictory evidence to verify that the unified
evidence authority boundary fails closed on every violation of the 8 criteria.
"""

from __future__ import annotations

import ast
import hashlib

from app.agent_runtime.behavioral_verifier import verify_rational_conservation_behavior
from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.evidence_authority import (
    EvidenceClass,
    admit_causal_conclusion,
    classify_evidence_tier,
)
from app.services.minimal_remediation import build_minimal_remediation

_VALID_REV = "a" * 40
_VALID_BLOB = "b" * 40
_VALID_SHA = hashlib.sha256(b"sample").hexdigest()


def _valid_kwargs(**overrides):
    base = dict(
        code="MULTI_STEP_INVARIANT_VIOLATION",
        revision=_VALID_REV,
        expected_revision=_VALID_REV,
        path="app/ledger.py",
        start_line=12,
        end_line=12,
        symbol="Ledger.withdraw",
        blob=_VALID_BLOB,
        sha256=_VALID_SHA,
        semantic_outcome="RAISED",
        behavioral_obligation="self.balance >= 0",
        triggering_state={"sequence": ["withdraw(150)"]},
        baseline_failed=True,
        verification_tier="SOURCE_BOUND_REPLAY",
        replay_executed=True,
        claimed_evidence_class=EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS,
        claimed_state="CONDITIONAL",
        claimed_remediation_status="UNCERTAIN_REMEDIATION_SCOPE",
        has_scoped_proof=False,
        universal_proof_claimed=False,
        disproved_sites=set(),
        remaining_assumptions=("Bounded AST execution over pinned revision.",),
    )
    base.update(overrides)
    return base


def test_valid_source_bound_concrete_witness_admitted():
    dec = admit_causal_conclusion(**_valid_kwargs())
    assert dec.admitted is True
    assert dec.evidence_class == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS
    assert dec.authority_state == "CONDITIONAL"
    assert dec.remediation_authority == "UNCERTAIN_REMEDIATION_SCOPE"
    assert all(dec.criteria_passed.values())


def test_valid_scoped_mathematical_proof_admitted_with_sound_remediation():
    dec = admit_causal_conclusion(
        **_valid_kwargs(
            claimed_state="VERIFIED_STATIC_DEFECT",
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
            claimed_remediation_status="SOUND_MINIMAL_REMEDIATION",
            has_scoped_proof=True,
            universal_proof_claimed=True,
        )
    )
    assert dec.admitted is True
    assert dec.evidence_class == EvidenceClass.SCOPED_MATHEMATICAL_PROOF
    assert dec.remediation_authority == "SOUND_MINIMAL_REMEDIATION"


def test_attack_stale_or_malformed_revision_and_path_traversal_rejected():
    d_stale = admit_causal_conclusion(**_valid_kwargs(revision="c" * 40, expected_revision=_VALID_REV))
    assert not d_stale.admitted and "STALE_OR_MISMATCHED_REVISION" in d_stale.reasons

    d_bad_rev = admit_causal_conclusion(**_valid_kwargs(revision="not-a-sha", expected_revision=None))
    assert not d_bad_rev.admitted and "INVALID_REVISION_SHA" in d_bad_rev.reasons

    d_trav = admit_causal_conclusion(**_valid_kwargs(path="../etc/passwd"))
    assert not d_trav.admitted and "INVALID_SOURCE_PATH" in d_trav.reasons

    d_no_hash = admit_causal_conclusion(**_valid_kwargs(blob=None, sha256=None))
    assert not d_no_hash.admitted and "MISSING_CONTENT_ATTESTATION" in d_no_hash.reasons

    d_bad_lines = admit_causal_conclusion(**_valid_kwargs(start_line=20, end_line=10))
    assert not d_bad_lines.admitted and "INVALID_LINE_RANGE" in d_bad_lines.reasons


def test_attack_analysis_failure_never_converted_to_confirmed_defect():
    for bad_outcome in ("UNSUPPORTED", "BUDGET_EXHAUSTED", "INTERNAL_ERROR", "PARSE_ERROR"):
        dec = admit_causal_conclusion(**_valid_kwargs(semantic_outcome=bad_outcome))
        assert dec.admitted is False
        assert dec.authority_state == "REJECTED"
        assert dec.evidence_class == EvidenceClass.UNRESOLVED_EVIDENCE


def test_attack_forged_abstract_oracle_claiming_source_bound_replay_rejected():
    dec = admit_causal_conclusion(
        **_valid_kwargs(
            verification_tier="OPERATIONAL_MODEL_ORACLE",
            replay_executed=True,
            claimed_evidence_class=EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS,
        )
    )
    assert dec.admitted is False
    assert "FORGED_REPLAY_AUTHORITY_ON_ABSTRACT_ORACLE" in dec.reasons


def test_attack_single_witness_cannot_claim_universal_proof():
    dec = admit_causal_conclusion(
        **_valid_kwargs(
            has_scoped_proof=False,
            universal_proof_claimed=True,
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
        )
    )
    assert dec.admitted is False
    assert "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF" in dec.reasons


def test_attack_conditional_finding_cannot_receive_sound_remediation():
    dec = admit_causal_conclusion(
        **_valid_kwargs(
            claimed_state="CONDITIONAL",
            claimed_remediation_status="SOUND_MINIMAL_REMEDIATION",
        )
    )
    assert dec.admitted is False
    assert "CONDITIONAL_OR_UNRESOLVED_CANNOT_RECEIVE_SOUND_REMEDIATION" in dec.reasons

    # Minimal remediation builder itself MUST also enforce UNCERTAIN_REMEDIATION_SCOPE for CONDITIONAL!
    brief = build_minimal_remediation(
        code="ZERO_DIVISOR",
        state="CONDITIONAL",
        path="app/math.py",
        line=10,
        function="ratio",
        condition="divisor may be zero",
        dependency_lines=[8],
    )
    assert brief.status == "UNCERTAIN_REMEDIATION_SCOPE"


def test_attack_contradictory_disproval_and_missing_assumptions_rejected():
    d_contra = admit_causal_conclusion(
        **_valid_kwargs(disproved_sites={("MULTI_STEP_INVARIANT_VIOLATION", "app/ledger.py", 12)})
    )
    assert not d_contra.admitted and "CONTRADICTED_BY_ATTESTED_DISPROVAL" in d_contra.reasons

    d_no_assump = admit_causal_conclusion(**_valid_kwargs(remaining_assumptions=()))
    assert not d_no_assump.admitted and "MISSING_REMAINING_ASSUMPTIONS" in d_no_assump.reasons

    d_no_fail = admit_causal_conclusion(**_valid_kwargs(baseline_failed=False))
    assert not d_no_fail.admitted and "OBSERVABLE_VIOLATION_NOT_ESTABLISHED" in d_no_fail.reasons


def test_abstract_oracles_never_inflate_to_source_bound_while_ast_replay_does():
    # Abstract rational oracle is OPERATIONAL_MODEL_ORACLE (not SOURCE_BOUND_REPLAY)
    rat = verify_rational_conservation_behavior(exact_step_rational="1/30", ndigits=2, witness_items=3)
    assert rat.verification_tier == "OPERATIONAL_MODEL_ORACLE"
    assert rat.replay_executed is False
    assert classify_evidence_tier(
        state="CONDITIONAL",
        verification_tier=rat.verification_tier,
        replay_executed=rat.replay_executed,
    ) == EvidenceClass.ABSTRACT_OPERATIONAL_MODEL

    # Real AST-executing rounding drift in analyze_workspace_causality DOES earn SOURCE_BOUND_REPLAY
    src_round = """
def sum_rounded(items, rate):
    total = 0.0
    for x in items:
        total += round(x * rate, 2)
    return total
"""
    exps = analyze_workspace_causality({"ledger.py": ast.parse(src_round)})
    rd = [e for e in exps if e.defect_code == "ACCUMULATION_ROUNDING_DRIFT"]
    assert rd, "Expected ACCUMULATION_ROUNDING_DRIFT"
    cf = rd[0].root_cause["counterfactual"]
    assert cf["verification_tier"] == "SOURCE_BOUND_REPLAY"
    assert cf["replay_executed"] is True
    assert rd[0].to_dict()["evidence_class"] == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS.value

    # Unexecutable rounding function (calls external sdk) MUST fall back honestly to OPERATIONAL_MODEL_ORACLE!
    src_unexec = """
import external_fx
def sum_rounded_fx(items):
    total = 0.0
    for x in items:
        total += round(external_fx.convert(x), 2)
    return total
"""
    exps_u = analyze_workspace_causality({"fx.py": ast.parse(src_unexec)})
    rd_u = [e for e in exps_u if e.defect_code == "ACCUMULATION_ROUNDING_DRIFT"]
    if rd_u:
        cf_u = rd_u[0].root_cause["counterfactual"]
        assert cf_u["verification_tier"] == "OPERATIONAL_MODEL_ORACLE"
        assert cf_u["replay_executed"] is False
        assert rd_u[0].to_dict()["evidence_class"] == EvidenceClass.ABSTRACT_OPERATIONAL_MODEL.value
