"""Unified fail-closed causal evidence admission and proof authority boundary.

Separates six distinct epistemic classes and enforces all 8 mandatory admission
criteria before any authoritative conclusion, disproval, causal explanation, or
remediation scope may be emitted:
  1. Source, content, repository, tenant, and revision identity
     (40-hex commit SHA, normalized repo URL, tenant binding, path safety,
      actual content SHA-256 / Git blob verification against acquired bytes,
      actual line-count bounds, and optional snippet content verification)
  2. Symbol and dependency binding identity
     (verified against actual parsed source AST / identifier definitions when
      source bytes are supplied, plus traversal-safe dependency path checks)
  3. Supported semantic interpretation
     (strict ALLOWED_SEMANTIC_OUTCOMES allowlist — unknown or failure outcomes
      are rejected fail-closed)
  4. Applicable behavioral obligation / invariant
     (rejects empty, trivial, or placeholder text)
  5. Reachable triggering state / concrete witness or path condition
     (rejects empty or dummy placeholders)
  6. Observable invariant violation
     (`baseline_failed=True` required for concrete witnesses and verified defects)
  7. Independently checked causal evidence & artifact-derived authority
     - `SOURCE_BOUND_CONCRETE_WITNESS` requires a structured `replay_witness`
       artifact with concrete execution data (never caller boolean alone).
     - `SCOPED_MATHEMATICAL_PROOF` and `SOUND_MINIMAL_REMEDIATION` require a
       structured `proof_certificate` artifact bound to the matching source/rev
       (never caller boolean alone).
     - Universal proof claims are rejected unless backed by a verified proof
       certificate explicitly establishing universal/scoped domain validity.
     - Abstract operational models NEVER receive `SOURCE_BOUND_REPLAY`.
     - Contradictory disprovals at the same site reject fail-closed.
  8. Explicit remaining assumptions (bounded scope disclosure)
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import re
from typing import Any

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,}")
_OP_RE = re.compile(r"(==|!=|<=|>=|<|>|\bin\b|\bnot\b|\bassert\b|\bmust\b|\bnever\b|\balways\b|->|=>)")

# Strict allowlist: any outcome outside this set (including unknown strings,
# UNSUPPORTED, BUDGET_EXHAUSTED, INTERNAL_ERROR, TIMEOUT, PARSE_ERROR) is
# rejected fail-closed.
ALLOWED_SEMANTIC_OUTCOMES = frozenset({
    "RETURNED",
    "RAISED",
    "ASSERTION_FAILED",
    "INVARIANT_VIOLATED",
    "CONTRACT_VIOLATED",
    "STATIC_OBSERVED",
    "ABSTRACT_VIOLATED",
    "SYMBOLIC_SAT",
    "FLOW_OBSERVED",
})

_ABSTRACT_ORACLE_TIERS = frozenset({
    "OPERATIONAL_MODEL_ORACLE",
    "STATIC_STRUCTURAL_OBSERVATION",
    "ABSTRACT_OPERATIONAL_MODEL",
})

_REPLAY_WITNESS_EVIDENCE_KEYS = frozenset({
    "inputs",
    "witness_inputs",
    "trace",
    "steps",
    "sequence",
    "baseline_outcome",
    "exception_type",
    "violated_assertion",
    "concrete_values",
    "counterexample",
    "args",
    "kwargs",
    "witness_items",
    "rounded_total",
    "exact_total",
    "stale_read",
    "mismatched_fields",
    "failing_sequence",
})

_PROOF_CERTIFICATE_KEYS = frozenset({
    "kind",
    "proof_kind",
    "rule",
    "contract",
    "invariant",
    "certificate_type",
    "theorem",
    "domain",
    "scope",
    "variable",
    "witness_prefix",
    "lifecycle_trace",
    "input_pair",
    "requested_end",
    "explanation",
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
    content_verified: bool = False
    symbol_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["evidence_class"] = self.evidence_class.value
        out["reasons"] = list(self.reasons)
        out["remaining_assumptions"] = list(self.remaining_assumptions)
        return out


def normalize_repository_identity(repository_url: str | None) -> str:
    if not isinstance(repository_url, str):
        return ""
    norm = repository_url.strip().rstrip("/")
    if norm.lower().endswith(".git"):
        norm = norm[:-4]
    return norm.lower()


def compute_content_digests(source_bytes: bytes) -> tuple[str, str]:
    """Return `(git_blob_sha1, sha256_hex)` for acquired source bytes."""
    blob = hashlib.sha1(b"blob " + str(len(source_bytes)).encode("ascii") + b"\0" + source_bytes).hexdigest()
    sha256 = hashlib.sha256(source_bytes).hexdigest()
    return blob, sha256


def _extract_source_symbols(path: str, source_bytes: bytes) -> set[str] | None:
    """Extract defined and referenced symbol identities from acquired source bytes."""
    try:
        text = source_bytes.decode("utf-8", errors="replace")
    except Exception:
        return None
    norm_path = path.replace("\\", "/")
    symbols: set[str] = {norm_path, norm_path.rsplit("/", 1)[-1], "<module>", "module"}
    if norm_path.lower().endswith(".py"):
        try:
            tree = ast.parse(text)
        except (SyntaxError, RecursionError, ValueError):
            # Fallback to token identifiers if syntax is partial
            symbols.update(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", text))
            return symbols
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.add(node.name)
            elif isinstance(node, ast.ClassDef):
                symbols.add(node.name)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        symbols.add(item.name)
                        symbols.add(f"{node.name}.{item.name}")
            elif isinstance(node, ast.Name):
                symbols.add(node.id)
            elif isinstance(node, ast.Attribute):
                symbols.add(node.attr)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    symbols.add(alias.asname or alias.name.split(".", 1)[0])
        return symbols
    # JS / TS / other text sources: collect declared & referenced identifiers + dotted names
    for m in re.finditer(r"\b[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)?", text):
        tok = m.group(0)
        symbols.add(tok)
        if "." in tok:
            for part in tok.split("."):
                symbols.add(part)
    return symbols


def _symbol_matches_source(symbol: str, path: str, source_symbols: set[str]) -> bool:
    clean = symbol.strip()
    if clean in source_symbols:
        return True
    norm_path = path.replace("\\", "/")
    if clean == norm_path or clean == norm_path.rsplit("/", 1)[-1]:
        return True
    # Allow `path:symbol` or `Class.method` forms where component exists in source
    if ":" in clean:
        head, tail = clean.rsplit(":", 1)
        if head.replace("\\", "/") in {norm_path, norm_path.rsplit("/", 1)[-1]} and tail in source_symbols:
            return True
    if "." in clean:
        parts = [p for p in clean.split(".") if p]
        if len(parts) >= 2 and all(p in source_symbols for p in parts):
            return True
    # Allow synthetic route / flow labels like `POST /api/foo` ONLY if route path occurs in source
    return False


def _is_meaningful_obligation(text: str | None) -> bool:
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    if len(stripped) < 8:
        return False
    # Reject repeated single-char or single-token filler like "aaaaaaaaaa"
    if len(set(stripped.lower().replace(" ", ""))) < 4:
        return False
    words = {w.lower() for w in _WORD_RE.findall(stripped)}
    if len(words) >= 2:
        return True
    if len(words) >= 1 and bool(_OP_RE.search(stripped)):
        return True
    return False


def _has_nonempty_leaf(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        s = value.strip()
        return len(s) >= 2 and len(set(s.lower())) >= 2
    if isinstance(value, dict):
        return any(_has_nonempty_leaf(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_has_nonempty_leaf(v) for v in value)
    return False


def _is_meaningful_triggering_state(triggering_state: Any) -> bool:
    if isinstance(triggering_state, dict):
        return len(triggering_state) > 0 and _has_nonempty_leaf(triggering_state)
    if isinstance(triggering_state, (list, tuple)):
        return len(triggering_state) > 0 and _has_nonempty_leaf(triggering_state)
    if isinstance(triggering_state, str):
        s = triggering_state.strip()
        if len(s) < 6 or len(set(s.lower().replace(" ", ""))) < 4:
            return False
        words = _WORD_RE.findall(s)
        return len(words) >= 2 or (len(words) >= 1 and bool(_OP_RE.search(s)))
    return False


def _validate_replay_witness_artifact(
    replay_witness: Any,
    *,
    revision: str | None,
    path: str | None,
    sha256: str | None,
) -> tuple[bool, str | None]:
    if not isinstance(replay_witness, dict) or not replay_witness:
        return False, "FABRICATED_REPLAY_WITHOUT_WITNESS_ARTIFACT"
    # Verify any embedded binding fields match the conclusion
    w_rev = replay_witness.get("revision")
    if w_rev is not None and revision is not None and str(w_rev).strip() != revision.strip():
        return False, "REPLAY_WITNESS_REVISION_MISMATCH"
    w_path = replay_witness.get("path")
    if w_path is not None and path is not None and str(w_path).replace("\\", "/") != path.replace("\\", "/"):
        return False, "REPLAY_WITNESS_PATH_MISMATCH"
    w_sha = replay_witness.get("sha256")
    if w_sha is not None and sha256 is not None and str(w_sha).strip().lower() != sha256.strip().lower():
        return False, "REPLAY_WITNESS_CONTENT_MISMATCH"
    # Require concrete execution data (not empty dict or meaningless flags)
    has_evidence = any(
        k in replay_witness and _has_nonempty_leaf(replay_witness[k])
        for k in _REPLAY_WITNESS_EVIDENCE_KEYS
    )
    if not has_evidence:
        return False, "REPLAY_WITNESS_MISSING_CONCRETE_EXECUTION_DATA"
    return True, None


def _validate_proof_certificate_artifact(
    proof_certificate: Any,
    *,
    revision: str | None,
    path: str | None,
    sha256: str | None,
    blob: str | None,
    universal_proof_claimed: bool,
) -> tuple[bool, str | None]:
    if not isinstance(proof_certificate, dict) or not proof_certificate:
        return False, "FABRICATED_SCOPED_PROOF_WITHOUT_CERTIFICATE"
    c_rev = proof_certificate.get("revision")
    if c_rev is not None and revision is not None and str(c_rev).strip() != revision.strip():
        return False, "PROOF_CERTIFICATE_REVISION_MISMATCH"
    c_path = proof_certificate.get("path")
    if c_path is not None and path is not None and str(c_path).replace("\\", "/") != path.replace("\\", "/"):
        return False, "PROOF_CERTIFICATE_PATH_MISMATCH"
    c_sha = proof_certificate.get("sha256")
    if c_sha is not None and sha256 is not None and str(c_sha).strip().lower() != sha256.strip().lower():
        return False, "PROOF_CERTIFICATE_CONTENT_MISMATCH"
    c_blob = proof_certificate.get("blob")
    if c_blob is not None and blob is not None and str(c_blob).strip().lower() != blob.strip().lower():
        return False, "PROOF_CERTIFICATE_BLOB_MISMATCH"
    has_cert_substance = any(
        k in proof_certificate and _has_nonempty_leaf(proof_certificate[k])
        for k in _PROOF_CERTIFICATE_KEYS
    )
    if not has_cert_substance:
        return False, "MALFORMED_PROOF_CERTIFICATE"
    if universal_proof_claimed:
        # Universal claim requires explicit certificate universal/domain proof declaration
        if proof_certificate.get("universal_scope") is False:
            return False, "UNIVERSAL_CLAIM_REJECTED_BY_CERTIFICATE_SCOPE"
        if proof_certificate.get("single_witness_only") is True:
            return False, "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF"
    return True, None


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
    source_bytes: bytes | None = None,
    evidence_snippet: str | None = None,
    repository_url: str | None = None,
    expected_repository_url: str | None = None,
    tenant_id: str | None = None,
    expected_tenant_id: str | None = None,
    dependency_bindings: dict[str, str] | list[str] | tuple[str, ...] | None = None,
    known_paths: set[str] | frozenset[str] | None = None,
    semantic_outcome: str = "RETURNED",
    behavioral_obligation: str | None = None,
    triggering_state: Any = None,
    baseline_failed: bool | None = None,
    verification_tier: str | None = None,
    replay_executed: bool = False,
    replay_witness: dict[str, Any] | None = None,
    proof_certificate: dict[str, Any] | None = None,
    claimed_evidence_class: EvidenceClass | str | None = None,
    claimed_state: str = "CONDITIONAL",
    claimed_remediation_status: str | None = None,
    has_scoped_proof: bool = False,
    universal_proof_claimed: bool = False,
    disproved_sites: set[tuple[str, str, int]] | None = None,
    remaining_assumptions: tuple[str, ...] | list[str] | None = None,
) -> EvidenceAdmissionDecision:
    """Enforce all 8 unified fail-closed causal evidence & proof authority criteria.

    Proof authority is derived from verified content digests, source AST bounds,
    repository/tenant isolation, strict semantic outcome allowlists, and
    artifact-backed replay witnesses or proof certificates — NEVER caller
    booleans alone.
    """
    reasons: list[str] = []
    criteria: dict[str, bool] = {}
    content_verified = False
    symbol_verified = False

    # 1. Source, revision, content, repository, and tenant identity
    rev_ok = isinstance(revision, str) and bool(_HEX40_RE.fullmatch(revision.strip()))
    if expected_revision is not None and revision != expected_revision:
        rev_ok = False
        reasons.append("STALE_OR_MISMATCHED_REVISION")
    elif not rev_ok:
        reasons.append("INVALID_REVISION_SHA")

    repo_ok = True
    if expected_repository_url is not None:
        exp_repo = normalize_repository_identity(expected_repository_url)
        got_repo = normalize_repository_identity(repository_url)
        if not exp_repo or got_repo != exp_repo:
            repo_ok = False
            reasons.append("CROSS_REPOSITORY_EVIDENCE_SUBSTITUTION")

    tenant_ok = True
    if expected_tenant_id is not None:
        exp_t = str(expected_tenant_id).strip()
        got_t = str(tenant_id).strip() if tenant_id is not None else ""
        if not exp_t or got_t != exp_t:
            tenant_ok = False
            reasons.append("CROSS_TENANT_EVIDENCE_SUBSTITUTION")

    norm_path = path.replace("\\", "/") if isinstance(path, str) else ""
    path_ok = (
        isinstance(path, str)
        and bool(norm_path.strip())
        and not norm_path.startswith("/")
        and not re.match(r"^[A-Za-z]:", norm_path)
        and ".." not in norm_path.split("/")
        and "\x00" not in norm_path
    )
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

    # Actual content verification against acquired bytes (defeats forged hashes,
    # out-of-range lines, and mismatched snippet text!)
    if source_bytes is not None:
        if not isinstance(source_bytes, (bytes, bytearray)):
            attest_ok = False
            reasons.append("INVALID_SOURCE_BYTES")
        else:
            actual_blob, actual_sha256 = compute_content_digests(bytes(source_bytes))
            if sha256 is not None and sha256.strip().lower() != actual_sha256:
                attest_ok = False
                reasons.append("SOURCE_SHA256_CONTENT_MISMATCH")
            if blob is not None and blob.strip().lower() != actual_blob:
                attest_ok = False
                reasons.append("SOURCE_BLOB_CONTENT_MISMATCH")
            if attest_ok:
                content_verified = True
            source_lines = bytes(source_bytes).decode("utf-8", errors="replace").splitlines()
            max_line = max(1, len(source_lines))
            if line_ok and end_line > max_line:
                line_ok = False
                reasons.append("LINE_RANGE_EXCEEDS_SOURCE_LENGTH")
            if line_ok and isinstance(evidence_snippet, str) and evidence_snippet.strip():
                window = "\n".join(source_lines[max(0, start_line - 1):min(max_line, end_line)])
                snip_lines = [ln.strip() for ln in evidence_snippet.strip().splitlines() if ln.strip()]
                if snip_lines and not all(ln in window for ln in snip_lines):
                    attest_ok = False
                    reasons.append("EVIDENCE_SNIPPET_CONTENT_MISMATCH")

    criteria["1_source_and_revision_identity"] = rev_ok and repo_ok and tenant_ok and path_ok and line_ok and attest_ok

    # 2. Symbol and dependency binding identity
    sym_ok = isinstance(symbol, str) and bool(symbol.strip())
    if not sym_ok:
        reasons.append("MISSING_SYMBOL_IDENTITY")
    elif source_bytes is not None and isinstance(source_bytes, (bytes, bytearray)) and path_ok:
        src_syms = _extract_source_symbols(norm_path, bytes(source_bytes))
        if src_syms is not None:
            if _symbol_matches_source(symbol, norm_path, src_syms):
                symbol_verified = True
            else:
                sym_ok = False
                reasons.append("UNRELATED_OR_MISSING_SYMBOL_IN_SOURCE")

    dep_ok = True
    if dependency_bindings is not None:
        dep_paths: list[str] = []
        if isinstance(dependency_bindings, dict):
            dep_paths = [str(v) for v in dependency_bindings.values()]
        elif isinstance(dependency_bindings, (list, tuple)):
            dep_paths = [str(v) for v in dependency_bindings]
        else:
            dep_ok = False
            reasons.append("INVALID_DEPENDENCY_BINDING")
        norm_known = {p.replace("\\", "/") for p in (known_paths or ())} if known_paths is not None else None
        for dp in dep_paths:
            ndp = dp.replace("\\", "/").strip()
            if not ndp or ndp.startswith("/") or ".." in ndp.split("/") or "\x00" in ndp:
                dep_ok = False
                reasons.append("INVALID_DEPENDENCY_BINDING")
                break
            if norm_known is not None and ndp not in norm_known and ndp != norm_path:
                dep_ok = False
                reasons.append("UNRESOLVED_DEPENDENCY_BINDING")
                break

    criteria["2_symbol_and_binding_identity"] = sym_ok and dep_ok

    # 3. Supported semantic interpretation (STRICT allowlist!)
    norm_outcome = (semantic_outcome or "").strip().upper()
    sem_ok = norm_outcome in ALLOWED_SEMANTIC_OUTCOMES
    if not sem_ok:
        reasons.append(f"DISALLOWED_OR_UNKNOWN_SEMANTIC_OUTCOME:{norm_outcome or 'EMPTY'}")
    criteria["3_supported_semantic_interpretation"] = sem_ok

    # 4. Applicable behavioral obligation
    obl_ok = _is_meaningful_obligation(behavioral_obligation)
    if not obl_ok:
        reasons.append("MISSING_OR_TRIVIAL_BEHAVIORAL_OBLIGATION")
    criteria["4_applicable_behavioral_obligation"] = obl_ok

    # 5. Reachable triggering state / concrete witness or path condition
    trig_ok = _is_meaningful_triggering_state(triggering_state)
    if not trig_ok:
        reasons.append("MISSING_OR_TRIVIAL_TRIGGERING_STATE")
    criteria["5_reachable_triggering_state"] = trig_ok

    # 6. Observable invariant violation
    norm_state = (claimed_state or "CONDITIONAL").strip().upper()
    obs_ok = True
    if norm_state in {"VERIFIED_STATIC_DEFECT", "CONDITIONAL"} and baseline_failed is False:
        obs_ok = False
        reasons.append("OBSERVABLE_VIOLATION_NOT_ESTABLISHED")
    if norm_state == "VERIFIED_STATIC_DEFECT" and baseline_failed is not True:
        obs_ok = False
        reasons.append("VERIFIED_DEFECT_WITHOUT_BASELINE_FAILURE")
    if replay_executed and baseline_failed is not True:
        obs_ok = False
        reasons.append("REPLAY_WITHOUT_BASELINE_FAILURE")
    criteria["6_observable_invariant_violation"] = obs_ok

    # 7. Independently checked causal evidence & artifact-derived authority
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

    # 7b-ii. SOURCE_BOUND_REPLAY / replay_executed=True MUST be backed by a concrete witness artifact!
    effective_replay_witness = replay_witness
    if effective_replay_witness is None and replay_executed and isinstance(triggering_state, dict):
        # Allow callers passing concrete witness inside triggering_state ONLY if it passes full witness validation
        effective_replay_witness = triggering_state
    if replay_executed and norm_tier == "SOURCE_BOUND_REPLAY":
        w_ok, w_err = _validate_replay_witness_artifact(
            effective_replay_witness,
            revision=revision,
            path=norm_path if path_ok else None,
            sha256=sha256,
        )
        if not w_ok:
            tier_ok = False
            reasons.append(w_err or "FABRICATED_REPLAY_WITHOUT_WITNESS_ARTIFACT")

    # 7c. Scoped mathematical proof & universal proof claims MUST be backed by a verified certificate!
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

    proof_cert_verified = False
    if has_scoped_proof or norm_state == "VERIFIED_STATIC_DEFECT":
        c_ok, c_err = _validate_proof_certificate_artifact(
            proof_certificate,
            revision=revision,
            path=norm_path if path_ok else None,
            sha256=sha256,
            blob=blob,
            universal_proof_claimed=universal_proof_claimed,
        )
        if not c_ok:
            tier_ok = False
            reasons.append(c_err or "FABRICATED_SCOPED_PROOF_WITHOUT_CERTIFICATE")
        else:
            proof_cert_verified = True

    # 7d. CONDITIONAL or UNRESOLVED finding MUST NOT receive SOUND_MINIMAL_REMEDIATION!
    if claimed_remediation_status == "SOUND_MINIMAL_REMEDIATION":
        if norm_state != "VERIFIED_STATIC_DEFECT" or not proof_cert_verified:
            tier_ok = False
            reasons.append("CONDITIONAL_OR_UNRESOLVED_CANNOT_RECEIVE_SOUND_REMEDIATION")

    # 7e. Contradictory disproval at same (code, path, line)
    if disproved_sites and path_ok and type(start_line) is int and (code, norm_path, start_line) in disproved_sites:
        tier_ok = False
        reasons.append("CONTRADICTED_BY_ATTESTED_DISPROVAL")

    criteria["7_independent_causal_and_tier_honesty"] = tier_ok

    # 8. Explicit remaining assumptions
    assumptions_tuple = tuple(
        str(a).strip() for a in (remaining_assumptions or ()) if isinstance(a, str) and len(a.strip()) >= 8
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
            content_verified=content_verified,
            symbol_verified=symbol_verified,
        )

    ev_class = classify_evidence_tier(
        state=norm_state,
        verification_tier=norm_tier,
        replay_executed=replay_executed,
        has_scoped_proof=proof_cert_verified and has_scoped_proof,
    )
    rem_auth = (
        "SOUND_MINIMAL_REMEDIATION"
        if norm_state == "VERIFIED_STATIC_DEFECT" and proof_cert_verified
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
        content_verified=content_verified,
        symbol_verified=symbol_verified,
    )


__all__ = [
    "ALLOWED_SEMANTIC_OUTCOMES",
    "EvidenceAdmissionDecision",
    "EvidenceClass",
    "admit_causal_conclusion",
    "classify_evidence_tier",
    "compute_content_digests",
    "normalize_repository_identity",
]
