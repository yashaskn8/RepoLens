"""Adversarial red-team tests for the independent proof-checking kernel (Section 2 & 3).

Covers ALL 15 mandatory proof-authority loopholes:
 1. Valid source hash + fabricated execution results
 2. Legitimate source revision + unrelated mathematical certificate
 3. Witness missing explicit revision, path, or digest bindings
 4. Structurally valid certificate with invalid derivation
 5. Certificate with fabricated solver outcomes
 6. Invalid satisfiability result presented as verified
 7. Valid proof applied to unrelated behavioral obligation
 8. Proof derived under assumptions that actual callers violate
 9. Universal proof claim lacking explicit verified domain
10. Concrete witness presented as universal proof
11. Valid mathematical result attached to unsupported program semantics
12. Genuine execution trace whose claimed causal interpretation is incorrect
13. Certificate referencing correct source but wrong operation
14. Previously valid proof reused after relevant dependencies change
15. Fabricated triggering_state promoted into replay evidence
"""

from __future__ import annotations

import hashlib

from app.agent_runtime.evidence_authority import (
    EvidenceClass,
    admit_causal_conclusion,
    compute_content_digests,
)

REV = "a" * 40
REPO = "https://github.com/example/proof-test"
TENANT = "tenant-proof-01"


def _admit_base(src: bytes, path: str = "calc.py", **overrides):
    blob, sha = compute_content_digests(src)
    kw = dict(
        code="ZERO_DIVISOR",
        revision=REV,
        expected_revision=REV,
        path=path,
        start_line=2,
        end_line=2,
        symbol="div_by",
        blob=blob,
        sha256=sha,
        source_bytes=src,
        repository_url=REPO,
        expected_repository_url=REPO,
        tenant_id=TENANT,
        expected_tenant_id=TENANT,
        semantic_outcome="RAISED",
        behavioral_obligation="Divisor must be non-zero before division in div_by",
        triggering_state={"x": 0},
        baseline_failed=True,
        verification_tier="SOURCE_BOUND_REPLAY",
        replay_executed=True,
        claimed_state="CONDITIONAL",
        remaining_assumptions=("Bounded isolated AST execution over pinned revision.",),
    )
    kw.update(overrides)
    return admit_causal_conclusion(**kw)


def test_loophole_01_valid_hash_fabricated_execution_result_rejected():
    # Safe function never raises ZeroDivisionError for x=5
    src = b"def div_by(x):\n    return 100 / (x + 1)\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "function": "div_by",
            "args": [5],
            "expected_exception": "ZeroDivisionError",
        },
    )
    assert not dec.admitted
    assert any("FABRICATED_REPLAY_EXECUTION_RESULT" in r for r in dec.reasons)


def test_loophole_01_positive_real_replay_verified():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "function": "div_by",
            "args": [0],
            "expected_exception": "ZeroDivisionError",
            "expected_line": 2,
        },
    )
    assert dec.admitted
    assert dec.evidence_class == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS
    assert dec.proof_verified is True
    assert dec.confirmation_scope == "EXISTENTIAL_WITNESS"


def test_loophole_02_unrelated_certificate_kind_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "UNRELATED_MADE_UP_THEOREM",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
        },
    )
    assert not dec.admitted
    assert any("UNKNOWN_OR_UNSUPPORTED_CERTIFICATE_KIND" in r for r in dec.reasons)


def test_loophole_03_witness_missing_explicit_bindings_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    dec = _admit_base(
        src,
        replay_witness={
            # Missing revision, path, sha256!
            "function": "div_by",
            "args": [0],
            "expected_exception": "ZeroDivisionError",
        },
    )
    assert not dec.admitted
    assert "REPLAY_WITNESS_MISSING_REVISION_BINDING" in dec.reasons


def test_loophole_04_invalid_mathematical_derivation_rejected():
    src = b"def div_by(x):\n    return 100 / (x - 5)\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "denominator_expr": "x - 5",
            "assignment": {"x": 2},  # 2 - 5 == -3 != 0!
        },
    )
    assert not dec.admitted
    assert "DENOMINATOR_NOT_ZERO_UNDER_ASSIGNMENT" in dec.reasons


def test_loophole_05_and_06_fabricated_solver_sat_and_unsat_rejected():
    src = b"def div_by(x, y):\n    return 100 / (x - y)\n"
    blob, sha = compute_content_digests(src)
    # Loophole 5: SAT without constraints/assignment
    d5 = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "SMT_SAT_WITNESS",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "SAT",
        },
    )
    assert not d5.admitted
    assert "FABRICATED_SOLVER_SAT_WITHOUT_ASSIGNMENT" in d5.reasons

    # Loophole 6: Invalid SAT assignment that falsifies constraints
    d6 = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "SMT_SAT_WITNESS",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "SAT",
            "constraints": ["x > 10", "x - y == 0"],
            "assignment": {"x": 2, "y": 5},
        },
    )
    assert not d6.admitted
    assert "INVALID_SOLVER_SAT_DERIVATION" in d6.reasons


def test_loophole_07_valid_proof_applied_to_unrelated_obligation_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        behavioral_obligation="Authentication token must expire within twenty minutes",
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "function": "div_by",
            "args": [0],
            "expected_exception": "ZeroDivisionError",
        },
    )
    assert not dec.admitted
    assert "OBLIGATION_MISMATCH_FOR_DEFECT_CODE" in dec.reasons


def test_loophole_08_proof_assumption_violated_by_actual_caller_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "constraints": ["x == 0"],
            "assignment": {"x": 0},
            "caller_assumptions": ["x >= 1"],
            "caller_observed_values": {"x": 0},
        },
    )
    assert not dec.admitted
    assert "PROOF_ASSUMPTION_VIOLATED_BY_ACTUAL_CALLER" in dec.reasons


def test_loophole_09_and_10_universal_proof_without_verified_domain_or_from_single_witness_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    # Loophole 9: Missing verified_domain
    d9 = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        universal_proof_claimed=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "universal_scope": True,
            # Missing verified_domain!
        },
    )
    assert not d9.admitted
    assert "UNIVERSAL_CLAIM_MISSING_VERIFIED_DOMAIN" in d9.reasons

    # Loophole 10: Single concrete witness claiming universal proof
    d10 = _admit_base(
        src,
        universal_proof_claimed=True,
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "function": "div_by",
            "args": [0],
            "expected_exception": "ZeroDivisionError",
        },
    )
    assert not d10.admitted
    assert "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF" in d10.reasons


def test_loophole_11_proof_attached_to_unsupported_semantics_rejected():
    src = b"def div_by(x):\n    y = eval('x')\n    return 100 / y\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        start_line=3,
        end_line=3,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "denominator_expr": "y",
            "assignment": {"y": 0},
        },
    )
    assert not dec.admitted
    assert any("PROOF_ATTACHED_TO_UNSUPPORTED_SEMANTICS" in r for r in dec.reasons)


def test_loophole_12_genuine_trace_with_wrong_causal_origin_rejected():
    src = (
        b"class Account:\n"
        b"    def __init__(self):\n"
        b"        self.balance = 10\n"
        b"    def noop(self):\n"
        b"        return self.balance\n"
        b"    def corrupt(self):\n"
        b"        self.balance = -5\n"
        b"    def check(self):\n"
        b"        assert self.balance >= 0\n"
    )
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        code="MULTI_STEP_STATE_INVARIANT_VIOLATION",
        start_line=9,
        end_line=9,
        symbol="Account.check",
        behavioral_obligation="Account balance must remain non-negative across transitions",
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "class_name": "Account",
            "sequence": [{"method": "noop", "args": []}, {"method": "corrupt", "args": []}],
            "invariant_method": "check",
            "expected_exception": "AssertionError",
            # Blames no-op step instead of corrupt!
            "claimed_origin_method": "noop",
        },
    )
    assert not dec.admitted
    assert "INVALID_CAUSAL_ORIGIN_NO_STATE_EFFECT" in dec.reasons


def test_loophole_13_certificate_correct_source_wrong_operation_rejected():
    # Line 2 has addition, NOT division!
    src = b"def div_by(x):\n    return 100 + x\n"
    blob, sha = compute_content_digests(src)
    dec = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "denominator_expr": "x",
            "assignment": {"x": 0},
        },
    )
    assert not dec.admitted
    assert "OPERATION_MISMATCH_NO_DIVISION_AT_LINE" in dec.reasons


def test_loophole_14_stale_proof_after_dependency_change_rejected():
    src = b"from helper import get_denom\ndef div_by():\n    return 100 / get_denom()\n"
    dep_old = b"def get_denom():\n    return 0\n"
    dep_new = b"def get_denom():\n    return 5\n"
    blob, sha = compute_content_digests(src)
    old_dep_sha = hashlib.sha256(dep_old).hexdigest()
    dec = _admit_base(
        src,
        start_line=3,
        end_line=3,
        workspace_sources={"calc.py": src, "helper.py": dep_new},
        replay_witness={
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "dependency_digests": {"helper.py": old_dep_sha},
            "function": "div_by",
            "args": [],
            "expected_exception": "ZeroDivisionError",
        },
    )
    assert not dec.admitted
    assert any("STALE_DEPENDENCY_DIGEST" in r for r in dec.reasons)


def test_loophole_15_fabricated_triggering_state_not_promoted_to_replay_witness():
    src = b"def div_by(x):\n    return 100 / x\n"
    dec = _admit_base(
        src,
        triggering_state={"witness_inputs": {"x": 0}, "replayed_exception": "ZeroDivisionError"},
        replay_witness=None,  # Must NOT fall back to triggering_state!
    )
    assert not dec.admitted
    assert "FABRICATED_REPLAY_WITHOUT_WITNESS_ARTIFACT" in dec.reasons


def test_soundness_16_vacuous_math_certificate_and_unknown_solver_status_rejected():
    src = b"def div_by(x):\n    return 100 / x\n"
    blob, sha = compute_content_digests(src)
    # Vacuous certificate with valid bindings + kind, ZERO checked obligations -> MUST REJECT!
    d_vac = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
        },
    )
    assert not d_vac.admitted
    assert "INCOMPLETE_OR_VACUOUS_PROOF_CERTIFICATE" in d_vac.reasons

    # UNKNOWN solver status MUST NEVER acquire proof authority!
    d_unk = _admit_base(
        src,
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNKNOWN",
            "constraints": ["x == 0"],
        },
    )
    assert not d_unk.admitted
    assert "SOLVER_STATUS_UNKNOWN_NOT_A_PROOF" in d_unk.reasons


def test_soundness_17_unsat_requires_verified_unsatisfiability_evidence():
    src = b"def ratio(x, y):\n    return x / y\n"
    blob, sha = compute_content_digests(src)

    # 1. Empty constraints with UNSAT -> REJECT
    d_empty = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNSAT",
        },
    )
    assert not d_empty.admitted
    assert "UNSAT_CLAIM_MISSING_CONSTRAINTS" in d_empty.reasons

    # 2. Satisfiable constraints falsely labeled UNSAT -> REJECT!
    d_fake_unsat = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNSAT",
            "constraints": ["x >= 1", "y >= 1", "x + y <= 10"],
        },
    )
    assert not d_fake_unsat.admitted
    assert "FABRICATED_UNSAT_CONSTRAINTS_ARE_SATISFIABLE" in d_fake_unsat.reasons

    # 3. Invalid Farkas weights (negative multiplier on inequality) -> REJECT!
    d_bad_farkas = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNSAT",
            "constraints": ["x - y <= 0", "y - x <= -1"],
            "unsat_weights": [-1, 1],
        },
    )
    assert not d_bad_farkas.admitted
    assert "INVALID_FARKAS_UNSAT_CERTIFICATE" in d_bad_farkas.reasons

    # 4. Genuine Farkas UNSAT certificate -> ACCEPTED!
    d_good_farkas = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNSAT",
            "constraints": ["x - y <= 0", "y - x <= -1"],
            "unsat_weights": [1, 1],
        },
    )
    assert d_good_farkas.admitted
    assert d_good_farkas.proof_verified is True

    # 5. Genuine Fourier-Motzkin UNSAT over Q (x + y <= 4, x >= 3, y >= 2) -> ACCEPTED!
    d_good_fm = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "RELATIONAL_CONSTRAINT",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "UNSAT",
            "constraints": ["x + y <= 4", "x >= 3", "y >= 2"],
        },
    )
    assert d_good_fm.admitted
    assert d_good_fm.proof_verified is True


def test_soundness_18_universal_claim_requires_domain_wide_verification_not_just_text():
    src = b"def ratio(x, y):\n    return x / y\n"
    blob, sha = compute_content_digests(src)

    # Textual verified_domain + single SAT point is NOT a domain-wide universal proof -> REJECT!
    d_text_only = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        universal_proof_claimed=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "universal_scope": True,
            "verified_domain": "all finite integers x, y where y == 0",
            "solver_status": "SAT",
            "constraints": ["y == 0"],
            "assignment": {"y": 0},
        },
    )
    assert not d_text_only.admitted
    assert "UNIVERSAL_CLAIM_LACKS_DOMAIN_WIDE_VERIFICATION" in d_text_only.reasons

    # Genuine domain-wide UNSAT proof (e.g. negation of guard is UNSAT) -> ACCEPTED!
    d_univ_unsat = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        universal_proof_claimed=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "universal_scope": True,
            "verified_domain": "all real pairs (x, y) with y == 0 and y != 0",
            "solver_status": "UNSAT",
            "constraints": ["y == 0", "y != 0"],
        },
    )
    assert d_univ_unsat.admitted
    assert d_univ_unsat.confirmation_scope == "SCOPED_PROOF"

    # Genuine finite-domain exhaustive check -> ACCEPTED!
    d_univ_finite = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        universal_proof_claimed=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "universal_scope": True,
            "verified_domain": "finite enum y in {0}",
            "domain_complete": True,
            "domain_values": [{"y": 0}],
            "universal_property": "y == 0",
        },
    )
    assert d_univ_finite.admitted


def test_soundness_19_math_constraints_must_bind_to_actual_source_semantics():
    src = b"def ratio(x, y):\n    return x / y\n"
    blob, sha = compute_content_digests(src)

    # Disconnected fake variables (`fake_a == 0` has zero overlap with `{ratio, x, y}`) -> REJECT!
    d_fake_vars = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "solver_status": "SAT",
            "constraints": ["fake_a == 0"],
            "assignment": {"fake_a": 0},
        },
    )
    assert not d_fake_vars.admitted
    assert "MATH_CONSTRAINTS_DISCONNECTED_FROM_SOURCE_SEMANTICS" in d_fake_vars.reasons

    # Numerator `x == 0` disguised as denominator_expr when division AST is `x / y` -> REJECT!
    d_wrong_denom = _admit_base(
        src,
        symbol="ratio",
        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
        replay_executed=False,
        has_scoped_proof=True,
        claimed_state="VERIFIED_STATIC_DEFECT",
        proof_certificate={
            "kind": "ARITHMETIC_CONTRADICTION",
            "revision": REV,
            "path": "calc.py",
            "sha256": sha,
            "blob": blob,
            "denominator_expr": "x",
            "assignment": {"x": 0},
        },
    )
    assert not d_wrong_denom.admitted
    assert "DENOMINATOR_PROOF_DISCONNECTED_FROM_DIVISION_AST" in d_wrong_denom.reasons
