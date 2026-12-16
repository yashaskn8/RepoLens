"""Phase 4 + Campaign 2 Adversarial Causal Evidence & Proof Authority Tests.

Attacks ALL 17 Section 4 forgery/bypass vectors:
  1. Well-formatted but incorrect source hashes (SHA-256 & Git blob)
  2. Stale / mismatched source revisions
  3. Cross-repository evidence substitution
  4. Cross-tenant evidence substitution
  5. Incorrect / out-of-range source line ranges
  6. Unrelated / missing symbol identities against actual source AST
  7. Invalid / unresolved dependency bindings
  8. Fabricated / trivial triggering conditions
  9. Trivial / inapplicable behavioral obligations
 10. Unknown / disallowed semantic outcome values (strict allowlist)
 11. Missing baseline failure evidence
 12. Fabricated replay_executed=True without concrete replay_witness artifact
 13. Fabricated has_scoped_proof=True without verified proof_certificate artifact
 14. Unsupported universal proof claims (single witness)
 15. Contradictory proof and disproval records
 16. Incorrect remediation authority on conditional/uncertified claims
 17. Evidence snippet referencing different source content than analyzed bytes
"""

from __future__ import annotations

import ast
import hashlib

from app.agent_runtime.behavioral_verifier import verify_rational_conservation_behavior
from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.evidence_authority import (
    ALLOWED_SEMANTIC_OUTCOMES,
    EvidenceClass,
    admit_causal_conclusion,
    classify_evidence_tier,
    compute_content_digests,
)
from app.services.minimal_remediation import build_minimal_remediation

_VALID_REV = "a" * 40
_VALID_REPO = "https://github.com/org-a/ledger-service"
_VALID_TENANT = "tenant-alpha"
_SAMPLE_SOURCE = (
    b"class Ledger:\n"
    b"    def __init__(self):\n"
    b"        self.balance = 100\n"
    b"\n"
    b"    def withdraw(self, amount):\n"
    b"        self.balance -= amount\n"
    b"        assert self.balance >= 0\n"
)
_VALID_BLOB, _VALID_SHA = compute_content_digests(_SAMPLE_SOURCE)


def _valid_kwargs(**overrides):
    base = dict(
        code="MULTI_STEP_INVARIANT_VIOLATION",
        revision=_VALID_REV,
        expected_revision=_VALID_REV,
        path="app/ledger.py",
        start_line=7,
        end_line=7,
        symbol="Ledger.withdraw",
        blob=_VALID_BLOB,
        sha256=_VALID_SHA,
        source_bytes=_SAMPLE_SOURCE,
        evidence_snippet="assert self.balance >= 0",
        repository_url=_VALID_REPO,
        expected_repository_url=_VALID_REPO,
        tenant_id=_VALID_TENANT,
        expected_tenant_id=_VALID_TENANT,
        dependency_bindings=["app/ledger.py"],
        known_paths={"app/ledger.py"},
        semantic_outcome="RAISED",
        behavioral_obligation="self.balance >= 0 must hold after withdraw",
        triggering_state={"sequence": ["withdraw(150)"], "inputs": [150]},
        baseline_failed=True,
        verification_tier="SOURCE_BOUND_REPLAY",
        replay_executed=True,
        replay_witness={
            "revision": _VALID_REV,
            "path": "app/ledger.py",
            "sha256": _VALID_SHA,
            "class_name": "Ledger",
            "sequence": [{"method": "withdraw", "args": [150]}],
            "expected_exception": "AssertionError",
        },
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
    assert dec.content_verified is True
    assert dec.symbol_verified is True
    assert all(dec.criteria_passed.values())


def test_valid_scoped_mathematical_proof_admitted_with_sound_remediation():
    cert = {
        "kind": "ATTESTED_CONTRACT_PROOF",
        "invariant": "self.balance >= 0",
        "revision": _VALID_REV,
        "path": "app/ledger.py",
        "sha256": _VALID_SHA,
        "blob": _VALID_BLOB,
        "universal_scope": True,
        "verified_domain": "All integer amounts > 100 passed to Ledger.withdraw on fresh Ledger(balance=100)",
        # Real domain-wide UNSAT proof that balance - amount >= 0 cannot hold when balance == 100 and amount >= 101
        "solver_status": "UNSAT",
        "constraints": ["balance - amount >= 0", "balance == 100", "amount >= 101"],
    }
    dec = admit_causal_conclusion(
        **_valid_kwargs(
            claimed_state="VERIFIED_STATIC_DEFECT",
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
            claimed_remediation_status="SOUND_MINIMAL_REMEDIATION",
            has_scoped_proof=True,
            proof_certificate=cert,
            universal_proof_claimed=True,
        )
    )
    assert dec.admitted is True
    assert dec.evidence_class == EvidenceClass.SCOPED_MATHEMATICAL_PROOF
    assert dec.remediation_authority == "SOUND_MINIMAL_REMEDIATION"


def test_attack_01_well_formatted_but_forged_hashes_rejected():
    forged_sha = hashlib.sha256(b"different content").hexdigest()
    forged_blob = "f" * 40
    d1 = admit_causal_conclusion(**_valid_kwargs(sha256=forged_sha))
    assert not d1.admitted and "SOURCE_SHA256_CONTENT_MISMATCH" in d1.reasons
    d2 = admit_causal_conclusion(**_valid_kwargs(blob=forged_blob))
    assert not d2.admitted and "SOURCE_BLOB_CONTENT_MISMATCH" in d2.reasons


def test_attack_02_stale_revision_and_path_traversal_rejected():
    d_stale = admit_causal_conclusion(**_valid_kwargs(revision="c" * 40, expected_revision=_VALID_REV))
    assert not d_stale.admitted and "STALE_OR_MISMATCHED_REVISION" in d_stale.reasons
    d_bad_rev = admit_causal_conclusion(**_valid_kwargs(revision="not-a-sha", expected_revision=None))
    assert not d_bad_rev.admitted and "INVALID_REVISION_SHA" in d_bad_rev.reasons
    d_trav = admit_causal_conclusion(**_valid_kwargs(path="../etc/passwd"))
    assert not d_trav.admitted and "INVALID_SOURCE_PATH" in d_trav.reasons
    d_no_hash = admit_causal_conclusion(**_valid_kwargs(blob=None, sha256=None))
    assert not d_no_hash.admitted and "MISSING_CONTENT_ATTESTATION" in d_no_hash.reasons


def test_attack_03_and_04_cross_repo_and_cross_tenant_substitution_rejected():
    d_repo = admit_causal_conclusion(
        **_valid_kwargs(repository_url="https://github.com/attacker/other-repo", expected_repository_url=_VALID_REPO)
    )
    assert not d_repo.admitted and "CROSS_REPOSITORY_EVIDENCE_SUBSTITUTION" in d_repo.reasons

    d_tenant = admit_causal_conclusion(
        **_valid_kwargs(tenant_id="tenant-beta", expected_tenant_id=_VALID_TENANT)
    )
    assert not d_tenant.admitted and "CROSS_TENANT_EVIDENCE_SUBSTITUTION" in d_tenant.reasons


def test_attack_05_06_07_line_range_symbol_and_dependency_binding_rejected():
    d_line = admit_causal_conclusion(**_valid_kwargs(start_line=99, end_line=99))
    assert not d_line.admitted and "LINE_RANGE_EXCEEDS_SOURCE_LENGTH" in d_line.reasons

    d_inv_range = admit_causal_conclusion(**_valid_kwargs(start_line=7, end_line=3))
    assert not d_inv_range.admitted and "INVALID_LINE_RANGE" in d_inv_range.reasons

    d_sym = admit_causal_conclusion(**_valid_kwargs(symbol="TotallyUnrelatedClass.phantom_method"))
    assert not d_sym.admitted and "UNRELATED_OR_MISSING_SYMBOL_IN_SOURCE" in d_sym.reasons

    d_dep_trav = admit_causal_conclusion(**_valid_kwargs(dependency_bindings=["../../secret.py"]))
    assert not d_dep_trav.admitted and "INVALID_DEPENDENCY_BINDING" in d_dep_trav.reasons

    d_dep_missing = admit_causal_conclusion(
        **_valid_kwargs(dependency_bindings=["app/nonexistent.py"], known_paths={"app/ledger.py"})
    )
    assert not d_dep_missing.admitted and "UNRESOLVED_DEPENDENCY_BINDING" in d_dep_missing.reasons


def test_attack_08_09_10_trivial_fields_and_unknown_semantic_outcomes_rejected():
    d_trig = admit_causal_conclusion(**_valid_kwargs(triggering_state="xyz", replay_executed=False, verification_tier="OPERATIONAL_MODEL_ORACLE", claimed_evidence_class=EvidenceClass.ABSTRACT_OPERATIONAL_MODEL))
    assert not d_trig.admitted and "MISSING_OR_TRIVIAL_TRIGGERING_STATE" in d_trig.reasons

    d_obl = admit_causal_conclusion(**_valid_kwargs(behavioral_obligation="aaaaaaaaaaaa"))
    assert not d_obl.admitted and "MISSING_OR_TRIVIAL_BEHAVIORAL_OBLIGATION" in d_obl.reasons

    for bad_outcome in ("UNSUPPORTED", "BUDGET_EXHAUSTED", "INTERNAL_ERROR", "PARSE_ERROR", "MAGIC_UNKNOWN_STATUS", ""):
        assert bad_outcome not in ALLOWED_SEMANTIC_OUTCOMES
        dec = admit_causal_conclusion(**_valid_kwargs(semantic_outcome=bad_outcome))
        assert dec.admitted is False
        assert dec.authority_state == "REJECTED"
        assert dec.evidence_class == EvidenceClass.UNRESOLVED_EVIDENCE


def test_attack_11_12_13_14_fabricated_booleans_without_artifacts_rejected():
    # 11. Missing baseline failure
    d_no_fail = admit_causal_conclusion(**_valid_kwargs(baseline_failed=False))
    assert not d_no_fail.admitted and "OBSERVABLE_VIOLATION_NOT_ESTABLISHED" in d_no_fail.reasons

    # 12. Fabricated replay_executed=True without concrete witness data
    d_fake_rep = admit_causal_conclusion(
        **_valid_kwargs(
            replay_executed=True,
            replay_witness={"note": "trust me"},
            triggering_state="some valid condition text here",
        )
    )
    assert not d_fake_rep.admitted and any(
        code in d_fake_rep.reasons
        for code in (
            "REPLAY_WITNESS_MISSING_CONCRETE_EXECUTION_DATA",
            "REPLAY_WITNESS_MISSING_REVISION_BINDING",
            "UNVERIFIABLE_REPLAY_WITNESS_MISSING_EXECUTABLE_RECIPE",
        )
    )

    # Witness pointing to different revision rejected
    d_stale_w = admit_causal_conclusion(
        **_valid_kwargs(
            replay_witness={"revision": "d" * 40, "sequence": ["withdraw(150)"]},
        )
    )
    assert not d_stale_w.admitted and "REPLAY_WITNESS_REVISION_MISMATCH" in d_stale_w.reasons

    # 13. Fabricated has_scoped_proof=True without verified proof_certificate
    d_fake_proof = admit_causal_conclusion(
        **_valid_kwargs(
            claimed_state="VERIFIED_STATIC_DEFECT",
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
            has_scoped_proof=True,
            proof_certificate=None,
        )
    )
    assert not d_fake_proof.admitted and "FABRICATED_SCOPED_PROOF_WITHOUT_CERTIFICATE" in d_fake_proof.reasons

    # 14. Single witness cannot claim universal proof
    d_univ = admit_causal_conclusion(
        **_valid_kwargs(
            has_scoped_proof=False,
            universal_proof_claimed=True,
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
        )
    )
    assert not d_univ.admitted and "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF" in d_univ.reasons

    # Certificate explicitly scoped as single_witness_only cannot claim universal proof
    d_univ2 = admit_causal_conclusion(
        **_valid_kwargs(
            claimed_state="VERIFIED_STATIC_DEFECT",
            claimed_evidence_class=EvidenceClass.SCOPED_MATHEMATICAL_PROOF,
            has_scoped_proof=True,
            proof_certificate={
                "kind": "ATTESTED_CONTRACT_PROOF",
                "revision": _VALID_REV,
                "path": "app/ledger.py",
                "sha256": _VALID_SHA,
                "blob": _VALID_BLOB,
                "single_witness_only": True,
            },
            universal_proof_claimed=True,
        )
    )
    assert not d_univ2.admitted and "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF" in d_univ2.reasons


def test_attack_15_16_17_contradiction_remediation_and_snippet_mismatch_rejected():
    # Abstract oracle claiming replay
    d_abs = admit_causal_conclusion(
        **_valid_kwargs(
            verification_tier="OPERATIONAL_MODEL_ORACLE",
            replay_executed=True,
            claimed_evidence_class=EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS,
        )
    )
    assert not d_abs.admitted and "FORGED_REPLAY_AUTHORITY_ON_ABSTRACT_ORACLE" in d_abs.reasons

    # 15. Contradictory disproval
    d_contra = admit_causal_conclusion(
        **_valid_kwargs(disproved_sites={("MULTI_STEP_INVARIANT_VIOLATION", "app/ledger.py", 7)})
    )
    assert not d_contra.admitted and "CONTRADICTED_BY_ATTESTED_DISPROVAL" in d_contra.reasons

    # 16. Conditional finding cannot receive SOUND_MINIMAL_REMEDIATION
    d_rem = admit_causal_conclusion(
        **_valid_kwargs(claimed_state="CONDITIONAL", claimed_remediation_status="SOUND_MINIMAL_REMEDIATION")
    )
    assert not d_rem.admitted and "CONDITIONAL_OR_UNRESOLVED_CANNOT_RECEIVE_SOUND_REMEDIATION" in d_rem.reasons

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

    # 17. Evidence snippet referencing different source content
    d_snip = admit_causal_conclusion(
        **_valid_kwargs(evidence_snippet="return self.balance * 999  # forged line not in file")
    )
    assert not d_snip.admitted and "EVIDENCE_SNIPPET_CONTENT_MISMATCH" in d_snip.reasons

    # Missing remaining assumptions
    d_no_assump = admit_causal_conclusion(**_valid_kwargs(remaining_assumptions=()))
    assert not d_no_assump.admitted and "MISSING_REMAINING_ASSUMPTIONS" in d_no_assump.reasons


def test_abstract_oracles_never_inflate_to_source_bound_while_ast_replay_does():
    rat = verify_rational_conservation_behavior(exact_step_rational="1/30", ndigits=2, witness_items=3)
    assert rat.verification_tier == "OPERATIONAL_MODEL_ORACLE"
    assert rat.replay_executed is False
    assert classify_evidence_tier(
        state="CONDITIONAL",
        verification_tier=rat.verification_tier,
        replay_executed=rat.replay_executed,
    ) == EvidenceClass.ABSTRACT_OPERATIONAL_MODEL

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
