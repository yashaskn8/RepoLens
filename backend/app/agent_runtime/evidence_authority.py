"""Unified fail-closed causal evidence admission and proof authority boundary.

Separates six distinct epistemic classes and enforces all 8 mandatory admission
criteria before any authoritative conclusion, disproval, causal explanation, or
remediation scope may be emitted:
  1. Source and revision identity (40-hex commit SHA, path, blob/sha256, line range)
  2. Symbol and binding identity
  3. Supported semantic interpretation (never UNSUPPORTED / BUDGET_EXHAUSTED / INTERNAL_ERROR)
  4. Applicable behavioral obligation / invariant
  5. Reachable triggering state / concrete witness or symbolic path condition
  6. Observable invariant violation (`baseline_failed=True` for concrete witnesses)
  7. Independently checked causal evidence with strict tier honesty
  8. Explicit remaining assumptions (bounded scope disclosure)

Fail-closed invariants:
  - An abstract operational model NEVER receives `SOURCE_BOUND_REPLAY` or `replay_executed=True`.
  - A single concrete witness NEVER receives `SCOPED_MATHEMATICAL_PROOF` / universal proof authority.
  - A `CONDITIONAL` or `UNRESOLVED` finding NEVER receives `SOUND_MINIMAL_REMEDIATION` authority.
  - Contradictory `disproved_sites` matching an active site are rejected fail-closed.
  - Malformed, forged, stale, incomplete, or unsupported analysis outcomes are rejected fail-closed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import re
from typing import Any

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_DISALLOWED_OUTCOMES = frozenset({
    "UNSUPPORTED",
    "BUDGET_EXHAUSTED",
    "INTERNAL_ERROR",
    "EXECUTION_ERROR",
    "TIMEOUT",
    "PARSE_ERROR",
})

_ABSTRACT_ORACLE_TIERS = frozenset({
    "OPERATIONAL_MODEL_ORACLE",
    "STATIC_STRUCTURAL_OBSERVATION",
    "ABSTRACT_OPERATIONAL_MODEL",
})


class EvidenceClass(str, Enum):
    STATIC_STRUCTURAL_OBSERVATION = "STATIC_STRUCTURAL_OBSERVATION"
    CONDITIONAL_HYPOTHESIS = "CONDITIONAL_HYPOTHESIS"
    ABSTRACT_OPERATIONAL_MODEL = "ABSTRACT_OPERATIONAL_MODEL"
    SOURCE_BOUND_CONCRETE_WITNESS = "SOURCE_BOUND_CONCRETE_WITNESS"
    SCOPED_MATHEMATICAL_PROOF = "SCOPED_MATHEMATICAL_PROOF"
    UNRESOLVED_EVIDENCE = "UNRESOLVED_EVIDENCE"


@dataclass(frozen=True)
class EvidenceAdmissionDecision:
    admitted: bool
    evidence_class: EvidenceClass
    authority_state: str  # "VERIFIED_STATIC_DEFECT" | "CONDITIONAL" | "UNRESOLVED" | "REJECTED"
    remediation_authority: str  # "SOUND_MINIMAL_REMEDIATION" | "UNCERTAIN_REMEDIATION_SCOPE"
    reasons: tuple[str, ...] = ()
    remaining_assumptions: tuple[str, ...] = ()
    criteria_passed: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["evidence_class"] = self.evidence_class.value
        out["reasons"] = list(self.reasons)
        out["remaining_assumptions"] = list(self.remaining_assumptions)
        return out


def classify_evidence_tier(
    *,
    state: str,
    verification_tier: str | None,
    replay_executed: bool,
    has_scoped_proof: bool = False,
) -> EvidenceClass:
    """Deterministically map verification provenance to one of the 6 strict EvidenceClass values."""
    norm_state = (state or "").strip().upper()
    norm_tier = (verification_tier or "").strip().upper()
    if norm_state == "UNRESOLVED":
        return EvidenceClass.UNRESOLVED_EVIDENCE
    if has_scoped_proof and norm_state == "VERIFIED_STATIC_DEFECT":
        return EvidenceClass.SCOPED_MATHEMATICAL_PROOF
    if replay_executed and norm_tier == "SOURCE_BOUND_REPLAY":
        return EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS
    if norm_tier in {"OPERATIONAL_MODEL_ORACLE", "ABSTRACT_OPERATIONAL_MODEL"}:
        return EvidenceClass.ABSTRACT_OPERATIONAL_MODEL
    if norm_tier == "STATIC_STRUCTURAL_OBSERVATION":
        return EvidenceClass.STATIC_STRUCTURAL_OBSERVATION
    if norm_state == "CONDITIONAL":
        return EvidenceClass.CONDITIONAL_HYPOTHESIS
    return EvidenceClass.STATIC_STRUCTURAL_OBSERVATION


def admit_causal_conclusion(
    *,
    code: str,
    revision: str | None,
    path: str | None,
    start_line: int | None,
    end_line: int | None,
    symbol: str | None,
    blob: str | None = None,
    sha256: str | None = None,
    expected_revision: str | None = None,
    semantic_outcome: str = "RETURNED",
    behavioral_obligation: str | None = None,
    triggering_state: Any = None,
    baseline_failed: bool | None = None,
    verification_tier: str | None = None,
    replay_executed: bool = False,
    claimed_evidence_class: EvidenceClass | str | None = None,
    claimed_state: str = "CONDITIONAL",
    claimed_remediation_status: str | None = None,
    has_scoped_proof: bool = False,
    universal_proof_claimed: bool = False,
    disproved_sites: set[tuple[str, str, int]] | None = None,
    remaining_assumptions: tuple[str, ...] | list[str] | None = None,
) -> EvidenceAdmissionDecision:
    """Enforce all 8 unified fail-closed causal evidence & proof authority criteria.

    Returns an `EvidenceAdmissionDecision`. Whenever ANY criterion or tier-honesty
    invariant is violated, `admitted` is False, `authority_state` is `"REJECTED"`,
    `evidence_class` is `EvidenceClass.UNRESOLVED_EVIDENCE`, and
    `remediation_authority` is `"UNCERTAIN_REMEDIATION_SCOPE"`.
    """
    reasons: list[str] = []
    criteria: dict[str, bool] = {}

    # 1. Source and revision identity
    rev_ok = isinstance(revision, str) and bool(_HEX40_RE.fullmatch(revision.strip()))
    if expected_revision is not None and revision != expected_revision:
        rev_ok = False
        reasons.append("STALE_OR_MISMATCHED_REVISION")
    elif not rev_ok:
        reasons.append("INVALID_REVISION_SHA")

    path_ok = isinstance(path, str) and bool(path.strip()) and not path.startswith(("/", "\\")) and ".." not in path.replace("\\", "/").split("/")
    if not path_ok:
        reasons.append("INVALID_SOURCE_PATH")

    line_ok = (
        type(start_line) is int
        and type(end_line) is int
        and 1 <= start_line <= end_line
    )
    if not line_ok:
        reasons.append("INVALID_LINE_RANGE")

    attest_ok = True
    if blob is not None and (not isinstance(blob, str) or not _HEX40_RE.fullmatch(blob.strip())):
        attest_ok = False
        reasons.append("MALFORMED_BLOB_HASH")
    if sha256 is not None and (not isinstance(sha256, str) or not _HEX64_RE.fullmatch(sha256.strip())):
        attest_ok = False
        reasons.append("MALFORMED_SHA256_HASH")
    if blob is None and sha256 is None:
        attest_ok = False
        reasons.append("MISSING_CONTENT_ATTESTATION")

    criteria["1_source_and_revision_identity"] = rev_ok and path_ok and line_ok and attest_ok

    # 2. Symbol and binding identity
    sym_ok = isinstance(symbol, str) and bool(symbol.strip())
    if not sym_ok:
        reasons.append("MISSING_SYMBOL_IDENTITY")
    criteria["2_symbol_and_binding_identity"] = sym_ok

    # 3. Supported semantic interpretation (never turn analysis failure into defect!)
    norm_outcome = (semantic_outcome or "").strip().upper()
    sem_ok = bool(norm_outcome) and norm_outcome not in _DISALLOWED_OUTCOMES
    if not sem_ok:
        reasons.append(f"UNSUPPORTED_SEMANTIC_OUTCOME:{norm_outcome or 'EMPTY'}")
    criteria["3_supported_semantic_interpretation"] = sem_ok

    # 4. Applicable behavioral obligation
    obl_ok = isinstance(behavioral_obligation, str) and len(behavioral_obligation.strip()) >= 6
    if not obl_ok:
        reasons.append("MISSING_BEHAVIORAL_OBLIGATION")
    criteria["4_applicable_behavioral_obligation"] = obl_ok

    # 5. Reachable triggering state / concrete witness or path condition
    trig_ok = (
        (isinstance(triggering_state, dict) and len(triggering_state) > 0)
        or (isinstance(triggering_state, (list, tuple)) and len(triggering_state) > 0)
        or (isinstance(triggering_state, str) and len(triggering_state.strip()) >= 3)
    )
    if not trig_ok:
        reasons.append("MISSING_TRIGGERING_STATE")
    criteria["5_reachable_triggering_state"] = trig_ok

    # 6. Observable invariant violation
    norm_state = (claimed_state or "CONDITIONAL").strip().upper()
    obs_ok = True
    if norm_state in {"VERIFIED_STATIC_DEFECT", "CONDITIONAL"} and baseline_failed is False:
        obs_ok = False
        reasons.append("OBSERVABLE_VIOLATION_NOT_ESTABLISHED")
    if replay_executed and baseline_failed is not True:
        obs_ok = False
        reasons.append("REPLAY_WITHOUT_BASELINE_FAILURE")
    criteria["6_observable_invariant_violation"] = obs_ok

    # 7. Independently checked causal evidence & strict tier honesty
    tier_ok = True
    norm_tier = (verification_tier or "").strip().upper()

    # 7a. Abstract operational model / static observation MUST NOT claim source-bound replay!
    if norm_tier in _ABSTRACT_ORACLE_TIERS and replay_executed:
        tier_ok = False
        reasons.append("FORGED_REPLAY_AUTHORITY_ON_ABSTRACT_ORACLE")

    # 7b. Claiming SOURCE_BOUND_REPLAY without replay_executed=True is inconsistent
    if norm_tier == "SOURCE_BOUND_REPLAY" and not replay_executed:
        tier_ok = False
        reasons.append("SOURCE_BOUND_TIER_WITHOUT_REPLAY")

    # 7c. Single concrete witness MUST NOT claim universal / scoped mathematical proof!
    claimed_cls_str = (
        claimed_evidence_class.value
        if isinstance(claimed_evidence_class, EvidenceClass)
        else (str(claimed_evidence_class).strip().upper() if claimed_evidence_class else "")
    )
    if universal_proof_claimed and not has_scoped_proof:
        tier_ok = False
        reasons.append("SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF")
    if claimed_cls_str == EvidenceClass.SCOPED_MATHEMATICAL_PROOF.value and not has_scoped_proof:
        tier_ok = False
        reasons.append("SCOPED_PROOF_CLAIMED_WITHOUT_PROOF_CERTIFICATE")
    if claimed_cls_str == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS.value and not (
        replay_executed and norm_tier == "SOURCE_BOUND_REPLAY"
    ):
        tier_ok = False
        reasons.append("ABSTRACT_ORACLE_INFLATED_TO_SOURCE_BOUND_WITNESS")

    # 7d. CONDITIONAL or UNRESOLVED finding MUST NOT receive SOUND_MINIMAL_REMEDIATION!
    if claimed_remediation_status == "SOUND_MINIMAL_REMEDIATION" and norm_state != "VERIFIED_STATIC_DEFECT":
        tier_ok = False
        reasons.append("CONDITIONAL_OR_UNRESOLVED_CANNOT_RECEIVE_SOUND_REMEDIATION")

    # 7e. Contradictory disproval at same (code, path, line)
    if disproved_sites and path_ok and type(start_line) is int and (code, path, start_line) in disproved_sites:
        tier_ok = False
        reasons.append("CONTRADICTED_BY_ATTESTED_DISPROVAL")

    criteria["7_independent_causal_and_tier_honesty"] = tier_ok

    # 8. Explicit remaining assumptions
    assumptions_tuple = tuple(
        str(a).strip() for a in (remaining_assumptions or ()) if isinstance(a, str) and a.strip()
    )
    assump_ok = len(assumptions_tuple) > 0
    if not assump_ok:
        reasons.append("MISSING_REMAINING_ASSUMPTIONS")
    criteria["8_explicit_remaining_assumptions"] = assump_ok

    admitted = all(criteria.values())
    if not admitted:
        return EvidenceAdmissionDecision(
            admitted=False,
            evidence_class=EvidenceClass.UNRESOLVED_EVIDENCE,
            authority_state="REJECTED",
            remediation_authority="UNCERTAIN_REMEDIATION_SCOPE",
            reasons=tuple(reasons),
            remaining_assumptions=assumptions_tuple,
            criteria_passed=criteria,
        )

    ev_class = classify_evidence_tier(
        state=norm_state,
        verification_tier=norm_tier,
        replay_executed=replay_executed,
        has_scoped_proof=has_scoped_proof,
    )
    rem_auth = (
        "SOUND_MINIMAL_REMEDIATION"
        if norm_state == "VERIFIED_STATIC_DEFECT" and has_scoped_proof
        else "UNCERTAIN_REMEDIATION_SCOPE"
    )
    return EvidenceAdmissionDecision(
        admitted=True,
        evidence_class=ev_class,
        authority_state=norm_state if norm_state in {"VERIFIED_STATIC_DEFECT", "CONDITIONAL", "UNRESOLVED"} else "CONDITIONAL",
        remediation_authority=rem_auth,
        reasons=(),
        remaining_assumptions=assumptions_tuple,
        criteria_passed=criteria,
    )


__all__ = [
    "EvidenceAdmissionDecision",
    "EvidenceClass",
    "admit_causal_conclusion",
    "classify_evidence_tier",
]
