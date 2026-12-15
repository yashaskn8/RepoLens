"""Bounded, model-free correctness investigations against exact repository snapshots."""

from __future__ import annotations

import ast
import copy
import logging
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from itertools import islice
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import DBAPIError, PendingRollbackError

from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.cross_language_contracts import analyze_cross_language_contracts
from app.agent_runtime.evidence_authority import (
    EvidenceClass,
    admit_causal_conclusion,
    normalize_repository_identity,
)
from app.agent_runtime.domain_contracts import (
    analyze_fallback_and_enum_contracts,
    detect_silent_invalid_input_drops,
    detect_unit_representation_mismatches,
)
from app.agent_runtime.deepresolve_clock_history import clock_history_candidates
from app.agent_runtime.deepresolve_concurrency import (
    find_concurrency_witness,
    valid_concurrency_witness,
)
from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
from app.agent_runtime.deepresolve_function_scope import MAX_MODULE_NODES
from app.agent_runtime.deepresolve_guard_proof import guard_proofs
from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
from app.agent_runtime.deepresolve_module_slice import (
    cross_module_slice,
    validate_certificate,
)
from app.agent_runtime.deepresolve_numeric_witness import (
    numeric_witnesses,
    valid_numeric_witness,
)
from app.agent_runtime.deepresolve_output import (
    MAX_OBSERVATIONS, binding_certificate, documented_exception, documented_inputs, duplicate_binding, output_observations,
    replay_explanation, replay_violations, range_violation,
)
from app.agent_runtime.deepresolve_path_witness import (
    find_witness,
    is_string_transform,
    valid_witness,
)
from app.agent_runtime.deepresolve_protocol import MODULES as PROTOCOL_MODULES
from app.agent_runtime.deepresolve_protocol import (
    find_protocol_witness,
    valid_protocol_witness,
)
from app.agent_runtime.deepresolve_source_index import retrieve_source_locations
from app.agent_runtime.repo_screener import screen_repository_inventory
from app.analysis.javascript_correctness import (
    javascript_semantic_defects,
    nullish_property_reads,
    verify_js_counterfactual,
)
from app.core.config import get_settings
from app.execution.application import (
    NewWorkPaused,
    WorkPolicyViolation,
    WorkSubmissionService,
    canonical_request_digest,
    deterministic_resource_id,
)
from app.execution.context import assert_current_claim, new_execution_session
from app.execution.cooperative import check_stop_requested
from app.execution.types import (
    DomainOutcome,
    FailureCode,
    RequestBudget,
    ResourceProfile,
    WorkKind,
)
from app.ingestion.classification import FileClass
from app.ingestion.git_inventory import InventoryBound
from app.ingestion.snapshot import SnapshotError
from app.models.execution import WorkItemModel
from app.security.redaction import redact_secrets
from app.services.source_review import (
    MAX_FILE_BYTES,
    SourceReadError,
    SourceReference,
    SourceTarget,
    _language,
    _pinned_snapshot,
    _planned_paths,
    causal_investigation_allowed,
    open_verified_index,
    read_verified_file,
    source_failure_code,
    source_review_scope,
)

MAX_FILES = 72
MAX_BATCHES = 34
logger = logging.getLogger(__name__)
MAX_INVENTORY_ENTRIES = 2400
MAX_BYTES = 2 * 1024 * 1024
MAX_CAUSAL_FILE_BYTES = 192 * 1024
MAX_LARGE_SOURCE_BYTES = 512 * 1024
MAX_HYPOTHESES = 24
MAX_DISPROVALS = 48
MAX_UNRESOLVED = 8
MAX_DEPENDENCY_SLICES = 4
MAX_CANDIDATE_RECORDS = 1024
MAX_SECONDS = 90
_EVIDENCE_RANK = {"VERIFIED_STATIC_DEFECT": 0, "CONDITIONAL": 1, "UNRESOLVED": 2}
_DISPOSITION_RANK = {"VERIFIED": 0, "DISPROVED": 0, "CONDITIONAL": 1, "UNRESOLVED": 2}
AUTHORITY_ERRORS = (DBAPIError, PendingRollbackError, InventoryBound, SnapshotError, OSError, ValueError, KeyError, TypeError)

# Revision-, tenant-, repository-, engine-version-, and policy-bound fact store.
# Never shares facts across tenants, repositories, engine versions, or analysis policies;
# uses monotonic evidence merge so partial batches cannot downgrade or overwrite stronger evidence.
_MAX_REVISION_FACT_ENTRIES = 64
_SEMANTIC_ENGINE_VERSION = "2026.12.hardened.v2"
_FACT_STORE_LOCK = threading.RLock()
_REVISION_FACT_STORE: OrderedDict[tuple[str, str, str, str, str, str], dict[str, Any]] = OrderedDict()

_EVIDENCE_STRENGTH_RANK = {
    "SCOPED_MATHEMATICAL_PROOF": 5,
    "VERIFIED_STATIC_DEFECT": 5,
    "SOURCE_BOUND_CONCRETE_WITNESS": 4,
    "ABSTRACT_OPERATIONAL_MODEL": 3,
    "STATIC_STRUCTURAL_OBSERVATION": 2,
    "CONDITIONAL_HYPOTHESIS": 1,
    "CONDITIONAL": 1,
    "UNRESOLVED_EVIDENCE": 0,
    "UNRESOLVED": 0,
}


def _fact_store_key(
    snapshot: str,
    revision: str,
    *,
    tenant_id: str | None = None,
    repository_url: str | None = None,
    engine_version: str | None = None,
    policy_digest: str | None = None,
) -> tuple[str, str, str, str, str, str]:
    return (
        str(tenant_id or "__legacy_local__").strip(),
        normalize_repository_identity(repository_url),
        str(snapshot).strip(),
        str(revision).strip(),
        str(engine_version or _SEMANTIC_ENGINE_VERSION).strip(),
        str(policy_digest or "default").strip(),
    )


def _conclusion_strength(item: dict[str, Any]) -> int:
    ev = str(item.get("evidence_class") or "").upper()
    st = str(item.get("state") or "").upper()
    return max(_EVIDENCE_STRENGTH_RANK.get(ev, 0), _EVIDENCE_STRENGTH_RANK.get(st, 0))


def record_revision_facts(
    snapshot: str,
    revision: str,
    facts: dict[str, Any],
    *,
    tenant_id: str | None = None,
    repository_url: str | None = None,
    engine_version: str | None = None,
    policy_digest: str | None = None,
) -> None:
    """Persist verified compositional/screening facts strictly scoped to
    `(tenant_id, repository_url, snapshot, revision, engine_version, policy_digest)`."""
    if not snapshot or not revision or not isinstance(facts, dict):
        return
    key = _fact_store_key(
        snapshot,
        revision,
        tenant_id=tenant_id,
        repository_url=repository_url,
        engine_version=engine_version,
        policy_digest=policy_digest,
    )
    with _FACT_STORE_LOCK:
        existing = _REVISION_FACT_STORE.get(key)
        if existing is None:
            merged: dict[str, Any] = {
                "tenant_id": key[0],
                "repository_url": key[1],
                "snapshot": key[2],
                "revision": key[3],
                "engine_version": key[4],
                "policy_digest": key[5],
                "screen_summaries": {},
                "cross_partners": {},
                "py_modules_meta": {},
                "scan_causal_conclusions": [],
                "scan_semantic_flows": [],
                "disproved_sites": set(),
            }
        else:
            _REVISION_FACT_STORE.move_to_end(key)
            merged = existing

        if isinstance(facts.get("screen_summaries"), dict):
            merged["screen_summaries"].update(copy.deepcopy(facts["screen_summaries"]))
        if isinstance(facts.get("cross_partners"), dict):
            for p, pset in facts["cross_partners"].items():
                merged["cross_partners"].setdefault(str(p), set()).update(str(x) for x in pset)
        if isinstance(facts.get("py_modules_meta"), dict):
            merged["py_modules_meta"].update(copy.deepcopy(facts["py_modules_meta"]))
        if isinstance(facts.get("scan_causal_conclusions"), list):
            by_key: dict[tuple[Any, Any, Any], dict[str, Any]] = {
                (c.get("code"), c.get("path"), c.get("line")): c
                for c in merged["scan_causal_conclusions"]
                if isinstance(c, dict)
            }
            for item in facts["scan_causal_conclusions"]:
                if not isinstance(item, dict):
                    continue
                ck = (item.get("code"), item.get("path"), item.get("line"))
                prev = by_key.get(ck)
                # Monotonic merge: never let a weaker/partial observation replace stronger evidence!
                if prev is None or _conclusion_strength(item) > _conclusion_strength(prev):
                    by_key[ck] = copy.deepcopy(item)
            merged["scan_causal_conclusions"] = list(by_key.values())
        if isinstance(facts.get("scan_semantic_flows"), list) and facts["scan_semantic_flows"]:
            # Monotonic merge: never let an empty partial batch overwrite existing flows!
            seen_fl = {
                (f.get("source_file"), f.get("source_line"), f.get("sink_file"), f.get("sink_line"), f.get("sink_kind"))
                for f in merged["scan_semantic_flows"]
                if isinstance(f, dict)
            }
            for fl in facts["scan_semantic_flows"]:
                if not isinstance(fl, dict):
                    continue
                fk = (fl.get("source_file"), fl.get("source_line"), fl.get("sink_file"), fl.get("sink_line"), fl.get("sink_kind"))
                if fk not in seen_fl:
                    seen_fl.add(fk)
                    merged["scan_semantic_flows"].append(copy.deepcopy(fl))
            merged["scan_semantic_flows"] = merged["scan_semantic_flows"][:32]
        if isinstance(facts.get("disproved_sites"), (set, list, tuple)):
            for d in facts["disproved_sites"]:
                if isinstance(d, (tuple, list)) and len(d) == 3:
                    merged["disproved_sites"].add((str(d[0]), str(d[1]), int(d[2])))

        _REVISION_FACT_STORE[key] = merged
        while len(_REVISION_FACT_STORE) > _MAX_REVISION_FACT_ENTRIES:
            _REVISION_FACT_STORE.popitem(last=False)


def get_revision_facts(
    snapshot: str,
    revision: str,
    *,
    tenant_id: str | None = None,
    repository_url: str | None = None,
    engine_version: str | None = None,
    policy_digest: str | None = None,
) -> dict[str, Any]:
    """Read an isolated deep copy of revision-bound facts; returns empty dict on any boundary mismatch."""
    if not snapshot or not revision:
        return {}
    key = _fact_store_key(
        snapshot,
        revision,
        tenant_id=tenant_id,
        repository_url=repository_url,
        engine_version=engine_version,
        policy_digest=policy_digest,
    )
    with _FACT_STORE_LOCK:
        entry = _REVISION_FACT_STORE.get(key)
        if entry is None:
            return {}
        _REVISION_FACT_STORE.move_to_end(key)
        return copy.deepcopy(entry)


def invalidate_revision_facts(
    *,
    tenant_id: str | None = None,
    repository_url: str | None = None,
    snapshot: str | None = None,
    revision: str | None = None,
) -> int:
    """Remove all cached revision facts matching the supplied boundary filters."""
    norm_repo = normalize_repository_identity(repository_url) if repository_url is not None else None
    norm_tenant = str(tenant_id).strip() if tenant_id is not None else None
    removed = 0
    with _FACT_STORE_LOCK:
        for k in list(_REVISION_FACT_STORE.keys()):
            if norm_tenant is not None and k[0] != norm_tenant:
                continue
            if norm_repo is not None and k[1] != norm_repo:
                continue
            if snapshot is not None and k[2] != str(snapshot).strip():
                continue
            if revision is not None and k[3] != str(revision).strip():
                continue
            del _REVISION_FACT_STORE[k]
            removed += 1
    return removed


class EngineResult(BaseModel):
    engine: str
    path: str | None = None
    anchor: int | None = None
    status: Literal["REQUESTED", "EXECUTED", "NOT_APPLICABLE", "UNSUPPORTED"]
    observations: int = 0


class Hypothesis(BaseModel):
    code: str
    location: SourceReference
    state: Literal["VERIFIED_STATIC_DEFECT", "CONDITIONAL", "UNRESOLVED"]
    function: str | None = None
    condition: str
    dependency_lines: list[int] = Field(default_factory=list)
    witness: dict | None = None
    counter_evidence: list[str] = Field(default_factory=list)


class RecordedDependency(BaseModel):
    path: str
    line: int
    relationship: Literal["CALLS", "IMPORTS", "DEPENDS_ON"]


class DependencySlice(BaseModel):
    path: str
    anchor: int
    certificate: dict


class InvestigationCoverage(BaseModel):
    inventory_entries: int = 0
    scope: Literal["repository", "target", "unknown"] = "unknown"
    eligible_files: int = 0
    unsupported_source_files: int = 0
    dispatched_files: int = 0
    previously_dispatched: int = 0
    pending_files: int = 0
    next_position: int = Field(default=0, ge=0, lt=MAX_INVENTORY_ENTRIES)
    plan_digest: str | None = None
    dispatched_mask: str = Field(default="0", pattern=r"^[0-9a-f]{1,600}$")
    omitted_hypotheses: int = 0
    omitted_candidates: int = 0
    skipped_path_anchors: int = 0
    examined_files: int = 0
    screened_files: int = 0
    verified_files: int = 0
    analyzed_bytes: int = 0
    unmodeled_functions: int = 0
    unresolved_candidates: int = 0
    inventory_complete: bool = False


class InvestigationDiagnostic(BaseModel):
    stage: str
    code: str
    driver_code: str | None = None
    path: str | None = None


class CandidateAssessment(BaseModel):
    path: str
    line: int
    check: str
    disposition: Literal["VERIFIED", "CONDITIONAL", "DISPROVED", "UNRESOLVED"]
    reason: str
    stages: list[str] = Field(default_factory=list)


class OperationDisproval(BaseModel):
    code: str
    column: int
    location: SourceReference
    assumption: str
    dependencies: list[SourceReference]


class CausalInvestigation(BaseModel):
    investigation_id: str
    objective: Literal["APPLICATION_CORRECTNESS"] = "APPLICATION_CORRECTNESS"
    revision: str
    snapshot: str | None = None
    status: Literal["UNKNOWN", "CONDITIONAL", "VERIFIED_STATIC_DEFECT"] = "UNKNOWN"
    evidence: list[SourceReference] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    disprovals: list[OperationDisproval] = Field(default_factory=list)
    dependencies: list[RecordedDependency] = Field(default_factory=list)
    dependency_slices: list[DependencySlice] = Field(default_factory=list)
    engines: list[EngineResult] = Field(default_factory=list)
    coverage: InvestigationCoverage = Field(default_factory=InvestigationCoverage)
    limitations: list[str] = Field(default_factory=list)
    diagnostics: list[InvestigationDiagnostic] = Field(default_factory=list)
    candidate_assessments: list[CandidateAssessment] = Field(default_factory=list)


def _python_symbol(tree, anchor):
    owner = next((node for node in tree.body if isinstance(node, ast.FunctionDef)
                  and node.lineno < anchor <= node.end_lineno), None)
    return redact_secrets(owner.name[:128]) if owner else None


def _fair_anchors(tree, anchors, limit, *, priorities=None):
    """Share scarce attempts across functions, prioritizing higher-risk operations first."""
    if len(anchors) <= limit:
        return anchors
    owners = list(node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    pri = priorities or {}
    grouped: dict[int, list[tuple[int, int]]] = {}
    for line in anchors:
        key = 0
        for owner in owners:
            if owner.lineno < line <= (owner.end_lineno or owner.lineno):
                key = owner.lineno
                break
        grouped.setdefault(key, []).append((pri.get(line, 1), line))
    ranked = []
    for key, items in grouped.items():
        items.sort()
        for slot, (priority, line) in enumerate(items, start=1):
            ranked.append((slot, priority, line))
    return [line for _, _, line in sorted(ranked)]


def _python_lock_schedule(source, text, tree, nodes, report):
    anchors = sorted({node.lineno for node in nodes if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute) and node.func.attr == "acquire"})
    if len(anchors) > 4:
        report.limitations.append("PYTHON_LOCK_ANCHOR_LIMIT")
    for anchor in _fair_anchors(tree, anchors, 4)[:4]:
        check_stop_requested()
        witness = find_concurrency_witness(text, anchor)
        verified = valid_concurrency_witness(witness, anchor, source.end)
        report.engines.append(EngineResult(engine="PYTHON_LOCK_SCHEDULE", path=source.path, anchor=anchor,
                                          status="EXECUTED", observations=int(verified)))
        if verified:
            blocked = witness["blocked_lines"]
            symbol = _python_symbol(tree, anchor)
            report.hypotheses.append(Hypothesis(
                code=witness["code"], location=source.model_copy(update={"start": anchor, "end": anchor, "symbol": symbol}),
                state="CONDITIONAL", function=symbol, witness=witness, dependency_lines=blocked,
                condition=(f"Under the modeled launcher and standard threading bindings, a finite schedule leaves both "
                           f"workers waiting for each other's lock at lines {blocked[0]} and {blocked[1]}."),
            ))
            break


def _python_resource_protocol(source, text, tree, nodes, report, *, excluded=()):
    operations = {"read", "getvalue", "acquire", "release", "execute", "commit", "rollback", "flush", "write"}
    anchors = sorted({node.lineno for node in nodes if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute) and node.func.attr in operations
                      and node.lineno not in excluded})
    # Closing a buffered resource can write to its backing stream. Keep a
    # separate bounded allowance so regular resource operations cannot hide it.
    close_anchors = sorted({node.lineno for node in nodes if isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Attribute) and node.func.attr == "close"
                            and node.lineno not in excluded} - set(anchors))
    if len(anchors) > 4 or len(close_anchors) > 2:
        report.limitations.append("PYTHON_RESOURCE_ANCHOR_LIMIT")
        anchors = _fair_anchors(tree, anchors, 4)
        close_anchors = _fair_anchors(tree, close_anchors, 2)
    for anchor in (*anchors[:4], *close_anchors[:2]):
        check_stop_requested()
        stages = {"SOURCE_VERIFIED": True, "DISCOVERED": True}
        witness = find_protocol_witness(text, anchor, on_stage=lambda stage, stages=stages: stages.setdefault(stage, True))
        verified = valid_protocol_witness(witness, anchor, source.end)
        modeled = "SEMANTICALLY_MODELED" in stages
        if verified:
            stages["EVIDENCE_ADMITTED"] = True
        report.engines.append(EngineResult(engine="PYTHON_RESOURCE_PROTOCOL", path=source.path, anchor=anchor,
                                          status="EXECUTED" if modeled else "UNSUPPORTED", observations=int(verified)))
        reason = "PYTHON_RESOURCE_SCOPE_UNSUPPORTED"
        if verified:
            reason = "RESOURCE_WITNESS_REPLAYED"
        elif "BUDGET_EXHAUSTED" in stages:
            reason = "PYTHON_RESOURCE_BUDGET_LIMIT"
        elif "PATH_BLOCKED" in stages and "ANCHOR_REACHED" not in stages:
            reason = "PYTHON_RESOURCE_RUNTIME_SEMANTICS_UNSUPPORTED"
        elif modeled:
            reason = "NO_WITNESS_IN_BOUNDED_RESOURCE_PATHS"
        _record_candidate(report, source.path, anchor, "PYTHON_RESOURCE_PROTOCOL",
                          "CONDITIONAL" if verified else "UNRESOLVED", reason, stages=stages)
        if verified:
            symbol = _python_symbol(tree, anchor)
            code = witness["code"]
            report.limitations.append("STANDARD_LIBRARY_BINDINGS_ASSUMPTION")
            if code.startswith(("CONNECTION_", "TRANSACTION_")):
                report.limitations.append("LEGACY_SQLITE_TRANSACTION_ASSUMPTION")
            report.hypotheses.append(Hypothesis(
                code=code, location=source.model_copy(update={"start": anchor, "end": anchor, "symbol": symbol}),
                state="CONDITIONAL", function=symbol, witness=witness,
                dependency_lines=sorted(set(witness["dependency_lines"]) | set(witness.get("object_sites", ()))),
                condition=(f"For modeled inputs {witness['inputs']}, the resource state established at line "
                           f"{witness['state_line']} leads to {code.lower().replace('_', ' ')} at this operation."),
            ))
    for anchor in (*anchors[4:16], *close_anchors[2:8]):
        _record_candidate(report, source.path, anchor, "PYTHON_RESOURCE_PROTOCOL", "UNRESOLVED",
                          "PYTHON_RESOURCE_ANCHOR_LIMIT", stages=("SOURCE_VERIFIED", "DISCOVERED", "BUDGET_EXHAUSTED"))


def _record_candidate(report, path, line, check, disposition, reason, *, stages=()):
    rows = report.candidate_assessments
    if len(rows) >= MAX_CANDIDATE_RECORDS:
        report.coverage.omitted_candidates += 1
        if report.coverage.omitted_candidates == 1:
            report.limitations.append("INVESTIGATION_CANDIDATE_LEDGER_LIMIT")
        if not rows or disposition == "UNRESOLVED":
            return
        weakest = max(range(len(rows)), key=lambda i: (_DISPOSITION_RANK[rows[i].disposition], i))
        if _DISPOSITION_RANK[disposition] >= _DISPOSITION_RANK[rows[weakest].disposition]:
            return
        rows.pop(weakest)
    rows.append(CandidateAssessment(path=path, line=line, check=check,
                                    disposition=disposition, reason=reason, stages=list(stages)))


def _python_numeric(source, text, report, *, proven=()):
    witnesses, assessments = numeric_witnesses(text)
    verified = {}
    for witness in witnesses:
        if not valid_numeric_witness(witness, source.end):
            continue
        code, line = witness["code"], witness["line"]
        if (code, line) in proven:
            continue
        symbol = redact_secrets(witness["function"][:128])
        witness["function"] = symbol
        if code == "NEGATIVE_FORMAT_PRECISION":
            condition = f"With modeled inputs {witness['inputs']}, the built-in numeric formatter rejects precision {witness['precision']}."
        elif code == "LARGE_INTEGER_ROUNDING":
            condition = (f"Converting {witness['original_integer']} to float produces {witness['rounded_integer']}. "
                         f"The branch at line {witness['comparison_line']} changes when the original integer is preserved. "
                         "The impact depends on whether the application requires exact integer boundaries.")
        else:
            condition = (f"For a duration of {witness['input_seconds']} seconds, separately taking the magnitudes of days and seconds "
                         f"produces {witness['observed_components']}. Normalizing the whole duration produces "
                         f"{witness['magnitude_components']}. The discrepancy matters when the downstream contract requires magnitude.")
        report.hypotheses.append(Hypothesis(
            code=code, location=source.model_copy(update={"start": line, "end": line, "symbol": symbol}),
            state="CONDITIONAL", function=symbol, condition=condition, witness=witness,
            dependency_lines=witness["dependency_lines"],
        ))
        verified[(code, line)] = witness
    if verified:
        report.limitations.append("STANDARD_LIBRARY_BINDINGS_ASSUMPTION")
    for item in assessments:
        line, code, state = item["line"], item["code"], item["state"]
        if (code, line) in proven:
            continue
        admitted = (code, line) in verified
        reason = {"NOT_REACHED": "NUMERIC_REPLAY_DID_NOT_REACH_OPERATION", "NO_WITNESS": "NO_WITNESS_IN_BOUNDED_REPLAY",
                  "BUDGET_LIMIT": "NUMERIC_ANCHOR_BUDGET", "WITNESS": "NUMERIC_WITNESS_NOT_ADMITTED"}[state]
        stages = ["SOURCE_VERIFIED", "DISCOVERED"]
        if state in {"NO_WITNESS", "WITNESS"}:
            stages.extend(("SEMANTICALLY_MODELED", "PATH_EXPLORED", "ANCHOR_REACHED"))
        elif state == "BUDGET_LIMIT":
            stages.append("BUDGET_EXHAUSTED")
        if state == "WITNESS":
            stages.extend(("WITNESS_GENERATED", "WITNESS_REPLAYED"))
        if admitted:
            stages.append("EVIDENCE_ADMITTED")
        _record_candidate(report, source.path, line, code, "CONDITIONAL" if admitted else "UNRESOLVED",
                          "PRIMITIVE_WITNESS_REPLAYED" if admitted else reason, stages=stages)
        report.engines.append(EngineResult(engine="PYTHON_NUMERIC_REPLAY", path=source.path, anchor=line,
                                          status="NOT_APPLICABLE" if state == "BUDGET_LIMIT" else "EXECUTED",
                                          observations=int(admitted)))


def _python(source: SourceReference, raw: bytes, report: CausalInvestigation) -> None:
    try:
        text = raw.decode("utf-8")
        tree = ast.parse(text)
    except (SyntaxError, UnicodeError, RecursionError):
        report.engines.append(EngineResult(engine="PYTHON_PATH_INTERPRETER", path=source.path, status="UNSUPPORTED"))
        report.limitations.append("SOURCE_PARSER_FAILED")
        return
    nodes = list(islice(ast.walk(tree), MAX_MODULE_NODES + 1))
    if len(nodes) > MAX_MODULE_NODES:
        report.limitations.append("PYTHON_AST_NODE_LIMIT")
        return
    candidate = duplicate_binding(nodes)
    if candidate:
        proof = binding_certificate(raw, source, report.revision, candidate)
        kind, _, first, line, _ = candidate
        report.engines.append(EngineResult(engine="PYTHON_MODULE_BINDING", path=source.path, anchor=line,
                                          status="EXECUTED" if proof else "UNSUPPORTED", observations=int(bool(proof))))
        _record_candidate(report, source.path, line, "PYTHON_DUPLICATE_BINDING",
                          "VERIFIED" if proof else "UNRESOLVED",
                          "COMPILER_DIAGNOSTIC_MATCH" if proof else "BINDING_NOT_VERIFIED")
        if proof:
            report.hypotheses.append(Hypothesis(
                code="PYTHON_DUPLICATE_BINDING", state="VERIFIED_STATIC_DEFECT",
                location=source.model_copy(update={"start": line, "end": line}),
                condition=(f"Python rejects this module before execution. A {kind} at line {line} "
                           f"repeats the name at line {first}, causing SyntaxError during compilation."),
                witness={"certificate": proof}, dependency_lines=[first],
            ))
        else:
            report.limitations.append("PYTHON_BINDING_NOT_VERIFIED")
        # No function-level execution path can be claimed for a module that fails compilation.
        return
    if source in report.evidence and (proof := range_violation(raw, source, report.revision, tree, report.limitations)):
        contract = proof["contract"]
        line = proof["line"]
        size = proof["calls"][0]["args"][0]
        item = proof["calls"][1]["args"][1]
        report.hypotheses.append(Hypothesis(
            code="OUTPUT_CONTRACT_VIOLATION", state="VERIFIED_STATIC_DEFECT", function=proof["function"],
            location=source.model_copy(update={"start": line, "end": line, "symbol": proof["function"]}),
            condition=(f"After setting all {size} positions to {item} on a fresh instance, "
                       f"the documented {contract['operation']} over [0, {size}) is {proof['expected']}. "
                       f"Replay returned {proof['actual']}."),
            witness={"certificate": proof},
            dependency_lines=[contract["constructor"], contract["setter"], contract["start"]],
        ))
        _record_candidate(report, source.path, line, "PYTHON_RECEIVER_REPLAY", "VERIFIED", "RANGE_CONTRACT_VIOLATION")
        report.engines.append(EngineResult(engine="PYTHON_RECEIVER_REPLAY", path=source.path,
                                          anchor=line, status="EXECUTED", observations=1))
    replayed_calls, proven_numeric, contract_lines, proven_outputs = set(), set(), set(), set()
    for proof in replay_violations(raw, source, report.revision, tree) if source in report.evidence else ():
        contract = proof["contract"]
        line = proof["line"]
        documented = contract["kind"] == "LITERAL_DOCUMENTED_EXAMPLE"
        singleton = contract["kind"] == "SINGLE_SAMPLE_INTERVAL"
        if documented or singleton:
            replayed_calls.add(line)
        code = "ZERO_DIVISOR" if proof.get("uncaught") == "ZeroDivisionError" else contract["kind"]
        proven_numeric.add((code, line))
        report.hypotheses.append(Hypothesis(
            code=code, state="VERIFIED_STATIC_DEFECT", function=proof["function"],
            location=source.model_copy(update={"start": line, "end": line, "symbol": proof["function"]}),
            condition=replay_explanation(proof),
            witness={**(proof.get("path_witness", {}) if documented else {}), "certificate": proof},
            dependency_lines=sorted({contract["start"], contract["example"], *proof.get("guards", []),
                                     *(proof["path_lines"] if singleton else ()),
                                     *(proof["dependency_lines"] if singleton else ()),
                                     *proof.get("returns", []),
                                     *proof.get("path_witness", {}).get("dependency_lines", []),
                                     *(write["line"] for write in proof.get("writes", []) if documented)} - {line}),
        ))
        engine = "PYTHON_CLOCK_HISTORY" if singleton else "PYTHON_NUMERIC_REPLAY"
        _record_candidate(report, source.path, line, engine, "VERIFIED", contract["kind"],
                          stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "PATH_EXPLORED",
                                  "ANCHOR_REACHED", "WITNESS_GENERATED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED"))
        report.engines.append(EngineResult(engine=engine, path=source.path,
                                          anchor=line, status="EXECUTED", observations=1))
    if source in report.evidence:
        contract_proofs, contract_disprovals = attested_contract_analysis(raw, source, report.revision)
        for cproof in contract_proofs:
            if (cproof.code, cproof.line) in proven_numeric:
                continue
            proven_numeric.add((cproof.code, cproof.line))
            replayed_calls.add(cproof.line)
            contract_lines.add(cproof.line)
            if cproof.code == "OUTPUT_CONTRACT_VIOLATION":
                proven_outputs.add(cproof.line)
            symbol = redact_secrets(cproof.function[:128])
            report.hypotheses.append(Hypothesis(
                code=cproof.code, state="VERIFIED_STATIC_DEFECT", function=symbol,
                location=source.model_copy(update={"start": cproof.line, "end": cproof.line, "symbol": symbol}),
                condition=cproof.condition, witness={"certificate": cproof.certificate},
                dependency_lines=list(cproof.dependency_lines),
            ))
            _record_candidate(report, source.path, cproof.line, cproof.code, "VERIFIED", "ATTESTED_CONTRACT_PROOF",
                              stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "PATH_EXPLORED",
                                      "ANCHOR_REACHED", "WITNESS_GENERATED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED"))
            report.engines.append(EngineResult(engine="PYTHON_CONTRACT_PROOF", path=source.path,
                                              anchor=cproof.line, status="EXECUTED", observations=1))
        for cdisp in contract_disprovals:
            proven_numeric.add((cdisp.code, cdisp.line))
            replayed_calls.add(cdisp.line)
            contract_lines.add(cdisp.line)
            contract_lines.update(cdisp.support_lines)
            if cdisp.code == "OUTPUT_CONTRACT_VIOLATION":
                proven_outputs.add(cdisp.line)
            symbol = redact_secrets(cdisp.function[:128])
            report.disprovals.append(OperationDisproval(
                code=cdisp.code, column=cdisp.column, assumption=cdisp.assumption,
                location=source.model_copy(update={"start": cdisp.line, "end": cdisp.line, "symbol": symbol}),
                dependencies=[source.model_copy(update={"start": ln, "end": ln})
                              for ln in cdisp.support_lines if 1 <= ln <= source.end],
            ))
            _record_candidate(report, source.path, cdisp.line, cdisp.code, "DISPROVED", "ATTESTED_CONTRACT_DISPROVAL",
                              stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "EVIDENCE_ADMITTED"))
            report.engines.append(EngineResult(engine="PYTHON_CONTRACT_PROOF", path=source.path,
                                              anchor=cdisp.line, status="EXECUTED", observations=1))
    example_inputs = documented_inputs(tree) if source in report.evidence else ()
    for observation in islice(output_observations(tree), MAX_OBSERVATIONS):
        check_stop_requested()
        if observation.line in proven_outputs:
            continue
        symbol = redact_secrets(observation.function)
        witness = observation.witness.copy()
        contract = witness.get("contract")
        if contract:
            for key in ("input", "expected", "actual"):
                witness[key] = redact_secrets(witness[key])
        line = observation.line
        dependencies = [contract["start"]] if contract else witness.get("dependency_lines", [])
        if contract:
            condition = (f"The literal documented example at lines {contract['start']}–{contract['end']} expects a different "
                         "string from the result of the closed built-in operations.")
            reason = "DOCUMENTED_EXAMPLE_MISMATCH"
        elif "fallback_length" in witness:
            condition = ("With no positional data, the fallback produces a fixed payload even when the requested "
                         "terminator is empty. This violates the documented option if dispatch selects the indicated "
                         "marker path, the pending list stays empty and rendering emits that payload unchanged.")
            reason = "GUARDED_TERMINATOR_BYPASS"
        else:
            condition = ("The line split maps distinct inputs with and without a final newline to the same "
                         "sequence. This violates a preservation contract if the downstream operation depends only on "
                         "these lines and their initial state.")
            reason = "LINE_BOUNDARY_COLLISION"
        report.hypotheses.append(Hypothesis(
            code="OUTPUT_CONTRACT_VIOLATION", function=symbol,
            location=source.model_copy(update={"start": line, "end": line, "symbol": symbol}),
            state="VERIFIED_STATIC_DEFECT" if contract else "CONDITIONAL",
            condition=condition,
            dependency_lines=dependencies, witness=witness,
        ))
        stages = ("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "PATH_EXPLORED", "WITNESS_GENERATED")
        if reason != "GUARDED_TERMINATOR_BYPASS":
            stages += ("WITNESS_REPLAYED",)
        _record_candidate(report, source.path, line, "PYTHON_LINE_OUTPUT", "CONDITIONAL" if not contract else "VERIFIED",
                          reason, stages=(*stages, "EVIDENCE_ADMITTED"))
    imports = {name.name for node in tree.body if isinstance(node, ast.Import) for name in node.names}
    if "threading" in imports:
        _python_lock_schedule(source, text, tree, nodes, report)
    if PROTOCOL_MODULES.intersection(imports):
        _python_resource_protocol(source, text, tree, nodes, report, excluded=contract_lines)
    for anchor, reason, witness in clock_history_candidates(tree):
        check_stop_requested()
        if anchor in replayed_calls:
            continue
        stages = ["SOURCE_VERIFIED", "DISCOVERED"]
        if reason != "CLOCK_HISTORY_SCOPE_UNSUPPORTED":
            stages.extend(("SEMANTICALLY_MODELED", "PATH_EXPLORED"))
        if witness is not None:
            stages.extend(("ANCHOR_REACHED", "WITNESS_GENERATED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED"))
            symbol = redact_secrets(witness["function"])
            report.hypotheses.append(Hypothesis(
                code=witness["code"], state="CONDITIONAL", function=symbol, witness={**witness, "function": symbol},
                location=source.model_copy(update={"start": anchor, "end": anchor, "symbol": symbol}),
                condition=(f"The same receiver reaches a zero divisor on call {witness['calls']} if construction establishes the "
                           "modeled fields with the declared defaults, the standard clock returns the same reading on each "
                           "serial call, and unmodeled output operations complete without changing the modeled state."),
                dependency_lines=witness["dependency_lines"],
            ))
        _record_candidate(report, source.path, anchor, "PYTHON_CLOCK_HISTORY",
                          "CONDITIONAL" if witness else "UNRESOLVED", reason, stages=stages)
        report.engines.append(EngineResult(engine="PYTHON_CLOCK_HISTORY", path=source.path, anchor=anchor,
                                          status="UNSUPPORTED" if reason == "CLOCK_HISTORY_SCOPE_UNSUPPORTED" else "EXECUTED",
                                          observations=int(witness is not None)))
    _python_numeric(source, text, report, proven=proven_numeric)
    annotations = set()
    for node in nodes:
        annotation = getattr(node, "annotation", None) or getattr(node, "returns", None)
        if annotation is not None:
            annotations.update(ast.walk(annotation))
    anchor_priorities: dict[int, int] = {}
    for node in nodes:
        if node in annotations:
            continue
        lineno = getattr(node, "lineno", None)
        if lineno is None or lineno in replayed_calls or lineno in contract_lines:
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            anchor_priorities[lineno] = min(anchor_priorities.get(lineno, 2), 0)
        elif isinstance(node, ast.Assert) and any(is_string_transform(child) for child in ast.walk(node.test)):
            anchor_priorities[lineno] = min(anchor_priorities.get(lineno, 2), 0)
        elif isinstance(node, ast.Subscript):
            anchor_priorities[lineno] = min(anchor_priorities.get(lineno, 2), 1)
    anchors = sorted(anchor_priorities)
    if not anchors:
        if not replayed_calls:
            report.engines.append(EngineResult(engine="PYTHON_PATH_INTERPRETER", path=source.path, status="NOT_APPLICABLE"))
        return
    if len(anchors) > 4:
        report.limitations.append("PYTHON_ANCHOR_LIMIT")
        anchors = _fair_anchors(tree, anchors, 4, priorities=anchor_priorities)
        report.coverage.skipped_path_anchors += len(anchors) - 4
    for anchor in anchors[:4]:
        check_stop_requested()
        symbol = _python_symbol(tree, anchor)

        stages = ["SOURCE_VERIFIED", "DISCOVERED"]

        def record(engine: str, observations: int, *, anchor: int = anchor, stages=stages) -> None:
            if engine == "NATIVE_Z3_EVALUATED":
                stages.append("SOLVER_EVALUATED")
            elif engine.startswith("NATIVE_Z3_") and engine != "NATIVE_Z3_REQUEST":
                stages.append(engine)
                if engine in {"NATIVE_Z3_PARENT_TIMEOUT", "NATIVE_Z3_SOLVER_TIMEOUT", "NATIVE_Z3_WORKER_FAILURE",
                              "NATIVE_Z3_INVALID_RESPONSE", "NATIVE_Z3_RESOURCE_LIMIT", "NATIVE_Z3_SOLVER_UNAVAILABLE",
                              "NATIVE_Z3_UNKNOWN", "NATIVE_Z3_INVALID_MODEL", "NATIVE_Z3_INVALID_CONSTRAINT"}:
                    report.limitations.append(engine)
            report.engines.append(EngineResult(engine=engine, path=source.path, anchor=anchor,
                                               status="REQUESTED" if engine == "NATIVE_Z3_REQUEST" else "EXECUTED",
                                               observations=observations))

        unsupported = []
        witness = find_witness(text, anchor, scoped_tree=tree, on_engine=record, on_unsupported=unsupported.append,
                               on_stage=stages.append, documented_inputs=example_inputs)
        verified = valid_witness(witness, anchor, source.end)
        proof = None
        if verified and witness["code"] == "ZERO_DIVISOR" and source in report.evidence:
            proof = documented_exception(raw, source, report.revision, witness)
        modeled = "SEMANTICALLY_MODELED" in stages
        report.engines.append(EngineResult(engine="PYTHON_PATH_INTERPRETER", path=source.path, anchor=anchor,
                                          status="EXECUTED" if modeled else "UNSUPPORTED", observations=int(verified)))
        if verified:
            reason = "DOCUMENTED_CALL_RAISES" if proof else "PATH_WITNESS_REPLAYED"
            stages.append("EVIDENCE_ADMITTED")
        elif unsupported:
            reason = unsupported[0]
        elif "BUDGET_EXHAUSTED" in stages:
            reason = "PYTHON_PATH_BUDGET_LIMIT"
        elif not modeled:
            reason = "PYTHON_PATH_FUNCTION_BODY_UNSUPPORTED"
        elif "PATH_BLOCKED" in stages and "ANCHOR_REACHED" not in stages:
            reason = "PYTHON_PATH_RUNTIME_SEMANTICS_UNSUPPORTED"
        else:
            reason = "NO_WITNESS_IN_BOUNDED_PATHS"
        _record_candidate(report, source.path, anchor, "PYTHON_PATH_INTERPRETER",
                          "VERIFIED" if proof else "CONDITIONAL" if verified else "UNRESOLVED", reason, stages=stages)
        unresolved_detail = (
            "The function or its relevant bindings are outside the interpreter's supported subset." if not modeled
            else "The bounded function replay did not establish a failure at this operation."
        )
        if not verified:
            report.coverage.unresolved_candidates += 1
            if report.coverage.unresolved_candidates > MAX_UNRESOLVED:
                report.limitations.append("INVESTIGATION_UNRESOLVED_DETAIL_LIMIT")
                continue
        assertion_assumption = " with assertions enabled" if verified and witness["code"] == "ASSERTION_FAILED" else ""
        if proof:
            contract = proof["contract"]
            report.hypotheses.append(Hypothesis(
                code=witness["code"], state="VERIFIED_STATIC_DEFECT", function=symbol,
                location=source.model_copy(update={"start": anchor, "end": anchor, "symbol": symbol}),
                condition=(f"The documented call at lines {contract['start']}–{contract['end']} with inputs "
                           f"{witness['inputs']} requires a normal return of {contract['expected']}, "
                           f"but the direct integer operation raises {proof['uncaught']} at line {anchor}."),
                witness={**witness, "certificate": proof}, dependency_lines=[contract["start"], *witness["dependency_lines"]],
            ))
            continue
        report.hypotheses.append(Hypothesis(
            code=witness["code"] if verified else "POSSIBLE_EVALUATION_FAILURE",
            location=source.model_copy(update={"start": anchor, "end": anchor, "symbol": symbol}),
            state="CONDITIONAL" if verified else "UNRESOLVED", function=symbol,
            condition=(f"With the recorded function entered under ordinary Python bindings, positional integer inputs "
                       f"{witness['inputs']} reach this failure{assertion_assumption}."
                       if verified else unresolved_detail),
            witness=witness if verified else None, dependency_lines=witness["dependency_lines"] if verified else [],
            counter_evidence=[] if verified else [unresolved_detail],
        ))
    for anchor in anchors[4:16]:
        _record_candidate(report, source.path, anchor, "PYTHON_PATH_INTERPRETER", "UNRESOLVED",
                          "PYTHON_PATH_ANCHOR_LIMIT", stages=("SOURCE_VERIFIED", "DISCOVERED", "BUDGET_EXHAUSTED"))


def _javascript(source: SourceReference, raw: bytes, report: CausalInvestigation) -> None:
    from app.services.minimal_remediation import build_minimal_remediation

    reads, unsupported, parsed = nullish_property_reads(source.language, raw)
    report.engines.append(EngineResult(engine="ECMASCRIPT_NULLISH_READ", path=source.path,
                                      status="EXECUTED" if parsed else "UNSUPPORTED", observations=len(reads)))
    if not parsed:
        report.limitations.append("SOURCE_PARSER_FAILED")
        return
    report.coverage.unmodeled_functions += unsupported
    if unsupported:
        report.limitations.append("ECMASCRIPT_BEHAVIOR_OUTSIDE_SUPPORTED_SUBSET")
    if len(reads) > MAX_HYPOTHESES:
        report.coverage.omitted_hypotheses += len(reads) - MAX_HYPOTHESES
        report.limitations.append("INVESTIGATION_HYPOTHESIS_LIMIT")
    for read in reads[:MAX_HYPOTHESES]:
        location = source.model_copy(update={"start": read.line, "end": read.line, "symbol": read.function})
        effect = "rejects the returned promise with a TypeError" if read.async_function else "raises a TypeError"
        report.hypotheses.append(Hypothesis(
            code="NULLISH_PROPERTY_READ", location=location, state="VERIFIED_STATIC_DEFECT", function=read.function,
            condition=f"When execution enters this function body, the unguarded property read encounters {read.value} and {effect}.",
            dependency_lines=[read.definition_line],
            witness={"receiver": read.value, "definition_line": read.definition_line, "failure_line": read.line},
        ))

    # Compositional JS/TS semantic & exception-flow analysis with genuine AST-byte counterfactual verification
    js_defects = javascript_semantic_defects(source.language, raw, file_path=source.path)
    if js_defects:
        report.engines.append(EngineResult(engine="ECMASCRIPT_SEMANTIC_FLOW", path=source.path,
                                          status="EXECUTED", observations=len(js_defects)))
    for jd in js_defects[:6]:
        loc = source.model_copy(update={"start": jd.line, "end": jd.line, "symbol": jd.function})
        distinct_root = jd.root_cause_line != jd.line
        cf_dict = verify_js_counterfactual(source.language, raw, jd, file_path=source.path)
        if cf_dict["necessary"] and cf_dict["sufficient"]:
            causality_class = "NECESSARY_AND_SUFFICIENT"
        elif cf_dict["necessary"]:
            causality_class = "NECESSARY"
        elif cf_dict["sufficient"]:
            causality_class = "SUFFICIENT"
        else:
            causality_class = "CONTRIBUTORY"
        competing = [
            {
                "hypothesis_id": "H_STALE_RECOVERY_FLAG_ORIGIN" if jd.stale_recovery_flag else "H_PRIMARY_INVARIANT_VIOLATION",
                "location": {"path": source.path, "function": jd.function, "line": jd.root_cause_line},
                "claim": jd.condition,
                "causality_class": causality_class,
                "counterfactual_eliminates_failure": bool(cf_dict["necessary"]),
                "masks_upstream_defect": False,
                "authority": "PROVEN_REQUIREMENT" if cf_dict["baseline_failed"] else "INFERRED_EXPECTATION",
                "supporting_evidence": [
                    jd.violated_invariant,
                    f"Counterfactual ({cf_dict['method']}): baseline_failed={cf_dict['baseline_failed']}, intervened_failed={cf_dict['intervened_failed']}.",
                ],
                "discriminating_evidence_needed": [],
                "counterfactual": cf_dict,
            }
        ]
        if jd.stale_recovery_flag:
            competing.append({
                "hypothesis_id": "H_LOCAL_FINALLY_SUPPRESSION_ONLY",
                "location": {"path": source.path, "function": jd.function, "line": jd.line},
                "claim": f"Only removing `throw` at line {jd.line} without updating `{jd.trigger_witness.get('stale_recovery_flag')}` in `catch` leaves the recovery state inconsistent.",
                "causality_class": "CONTRIBUTORY",
                "counterfactual_eliminates_failure": bool(cf_dict.get("secondary_flag_sync_clears_stale", False)),
                "masks_upstream_defect": True,
                "authority": "INFERRED_EXPECTATION",
                "supporting_evidence": [
                    f"`catch` recovery at line {jd.root_cause_line} omitted updating `{jd.trigger_witness.get('stale_recovery_flag')}`.",
                    f"Secondary flag-sync counterfactual: clears_stale={cf_dict.get('secondary_flag_sync_clears_stale')}, still_masks_try_error={cf_dict.get('secondary_flag_sync_still_masks_try_error')}.",
                ],
                "discriminating_evidence_needed": [],
                "counterfactual": cf_dict,
            })
        causal_dict = {
            "defect_code": jd.code,
            "observable_symptom": jd.symptom,
            "failure_location": {"path": source.path, "function": jd.function, "line": jd.line},
            "triggering_condition": jd.trigger_witness,
            "propagation_chain": list(jd.propagation_chain),
            "contributing_factors": [f"Stale recovery flag `{jd.trigger_witness.get('stale_recovery_flag')}` across catch->finally"] if jd.stale_recovery_flag else [f"Abrupt completion in finally for try at line {jd.trigger_witness.get('try_line')}"],
            "violated_invariant": jd.violated_invariant,
            "contract_authority": "PROVEN_REQUIREMENT" if cf_dict["baseline_failed"] else "INFERRED_EXPECTATION",
            "root_cause": {
                "path": source.path,
                "function": jd.function,
                "line": jd.root_cause_line,
                "blame": "UPSTREAM_RECOVERY_STATE" if jd.stale_recovery_flag else "PRIMARY_ORIGIN",
                "causality_class": causality_class,
                "distinct_from_failure_site": distinct_root,
                "counterfactual": cf_dict,
            },
            "competing_explanations": competing,
            "uncertainty_resolution_plan": [
                f"Verify whether runtime error handlers or callers of `{jd.function or source.path}` depend on the primary `try`/`catch` error or recovered state being preserved.",
            ],
            "llm_used": False,
        }
        # Never grant VERIFIED_STATIC_DEFECT remediation authority to a CONDITIONAL hypothesis!
        remediation = build_minimal_remediation(
            code=jd.code, state="CONDITIONAL", path=source.path,
            line=jd.root_cause_line, function=jd.function, condition=jd.condition,
            dependency_lines=jd.dependency_lines, witness=jd.trigger_witness,
        ).to_dict()
        report.hypotheses.append(Hypothesis(
            code=jd.code, location=loc, state="CONDITIONAL", function=jd.function,
            condition=redact_secrets(jd.condition),
            dependency_lines=list(jd.dependency_lines),
            witness={
                **jd.trigger_witness,
                "causal_explanation": causal_dict,
                "minimal_remediation": remediation,
            },
        ))
        _record_candidate(report, source.path, jd.line, jd.code, "CONDITIONAL", "ECMASCRIPT_SEMANTIC_FLOW",
                          stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "COUNTERFACTUAL_CHECKED", "EVIDENCE_ADMITTED"))


Engine = Callable[[SourceReference, bytes, CausalInvestigation], None]
ENGINES: dict[str, Engine] = {"python": _python, "javascript": _javascript, "typescript": _javascript, "tsx": _javascript}


def _analyze_file(source, raw, report):
    # Each engine has its own work bounds. Apply the display cap only after
    # merging every bounded observation for this file.
    ENGINES[source.language](source, raw, report)
    report.coverage.dispatched_files += 1
    _retain_hypotheses(report)


def _retain_hypotheses(report):
    def _rank_key(claim: Hypothesis) -> tuple[int, int, int, int, int]:
        w = claim.witness if isinstance(claim.witness, dict) else {}
        ce = w.get("causal_explanation") if isinstance(w.get("causal_explanation"), dict) else {}
        rc = ce.get("root_cause") if isinstance(ce.get("root_cause"), dict) else {}
        ev_cls = str(w.get("evidence_class") or ce.get("evidence_class") or "")
        auth_rank = 0 if ce.get("contract_authority") == "PROVEN_REQUIREMENT" else 1
        tier_rank = (
            0 if ev_cls in {"SCOPED_MATHEMATICAL_PROOF", "SOURCE_BOUND_CONCRETE_WITNESS"}
            else 1 if ev_cls == "ABSTRACT_OPERATIONAL_MODEL"
            else 2
        )
        prop_len = len(ce.get("propagation_chain") or ()) if isinstance(ce.get("propagation_chain"), list) else 0
        consequence_rank = 0 if (prop_len >= 3 or w.get("stale_recovery_flag") or w.get("bypassed_cleanup_line")) else 1
        distinct_root_rank = 0 if rc.get("distinct_from_failure_site") else 1
        return (_EVIDENCE_RANK[claim.state], auth_rank, tier_rank, consequence_rank, distinct_root_rank)

    report.hypotheses.sort(key=_rank_key)
    if len(report.hypotheses) > MAX_HYPOTHESES:
        report.coverage.omitted_hypotheses += len(report.hypotheses) - MAX_HYPOTHESES
        del report.hypotheses[MAX_HYPOTHESES:]
        report.limitations.append("INVESTIGATION_HYPOTHESIS_LIMIT")


def _eligible_entries(index, db, scan, target, report):
    if target:
        report.coverage.scope = "target"
        paths = list(_planned_paths(db, scan, target, report.limitations))
        report.coverage.eligible_files = len(paths)
        for path in paths:
            report.coverage.inventory_entries += 1
            yield path, index.file_entry(path)
        return
    report.coverage.scope = "repository"
    python = deque()
    ecmascript = deque()
    for entry in index.iter_files():
        check_stop_requested()
        if report.coverage.inventory_entries >= MAX_INVENTORY_ENTRIES:
            report.limitations.append("INVESTIGATION_INVENTORY_LIMIT")
            break
        report.coverage.inventory_entries += 1
        language = _language(entry.path)
        if entry.classification == FileClass.SOURCE.value:
            if language in ENGINES:
                (python if language == "python" else ecmascript).append(entry)
            else:
                report.coverage.unsupported_source_files += 1
    report.coverage.eligible_files = len(python) + len(ecmascript)
    all_eligible = [(entry.path, entry, _language(entry.path)) for queue in (python, ecmascript) for entry in queue]
    screen_summaries, cross_partners = screen_repository_inventory(
        index,
        all_eligible,
        max_file_bytes=MAX_CAUSAL_FILE_BYTES,
        max_screen_files=MAX_INVENTORY_ENTRIES,
        check_stop=check_stop_requested,
    )
    report.coverage.screened_files = len(screen_summaries)
    high_risk_count = sum(1 for s in screen_summaries if s.risk_score > 0)
    if report.snapshot and report.revision:
        record_revision_facts(
            report.snapshot,
            report.revision,
            {
                "screen_summaries": {s.path: {"risk_score": s.risk_score, "signals": list(s.signals), "py_fn": list(s.py_function_summaries)} for s in screen_summaries},
                "cross_partners": cross_partners,
            },
            tenant_id=str(getattr(scan, "owner_user_id", None) or "legacy-local"),
            repository_url=getattr(scan, "repository_url", None),
        )
    report.engines.append(EngineResult(
        engine="REPO_WIDE_SEMANTIC_SCREENER", status="EXECUTED", observations=high_risk_count,
    ))
    selected = set()
    if report.coverage.eligible_files > MAX_FILES:
        roots = list(dict.fromkeys(entry.path for queue in (python, ecmascript) if queue
                                   for entry in (queue[0], queue[-1])))
        results = retrieve_source_locations(db, tenant=scan.owner_user_id, repository_url=scan.repository_url,
                                            revision=scan.commit_hash, scan_id=scan.id, anchor_texts=(),
                                            dependency_paths=roots)
        available = {entry.path: entry for queue in (python, ecmascript) for entry in queue
                     if entry.size_bytes <= MAX_CAUSAL_FILE_BYTES}
        candidates = dict.fromkeys(row["file_path"] for row in results["source_candidates"]
                                   if row.get("channel") == "RECORDED_INCOMING_EDGE" and row.get("file_path") in available)
        for path in islice(candidates, 4):
            selected.add(path)
            yield path, available[path]
        # Risk-prioritized scheduling: persisted index signals + O(N) repo-wide semantic screening
        # + demand-driven cross-language API partner co-scheduling.
        try:
            from sqlalchemy import select
            from app.models.intelligence import IndexSignalModel
            signal_rows = db.execute(
                select(IndexSignalModel.path, IndexSignalModel.priority)
                .where(
                    IndexSignalModel.tenant_id == scan.owner_user_id,
                    IndexSignalModel.repository_id == index.repository_id,
                )
                .order_by(IndexSignalModel.priority.desc(), IndexSignalModel.path.asc())
                .limit(64)
            ).all()
            for sig_path, _ in signal_rows:
                if sig_path in available and sig_path not in selected:
                    selected.add(sig_path)
                    yield sig_path, available[sig_path]
                    if len(selected) >= 16:
                        break
        except Exception:
            pass
        # Stratified multi-language risk scheduling:
        # Phase 1: primary Python anomalies (up to 16) + primary JS/TS anomalies (up to 22) FIRST,
        # so partner co-loading can NEVER crowd out a primary high-risk defect file.
        # Phase 2: co-load direct contract/cross-language partners of Phase 1 files (up to 52 total).
        py_ranked = [s for s in screen_summaries if s.language == "python" and s.risk_score > 0]
        js_ranked = [s for s in screen_summaries if s.language != "python" and s.risk_score > 0]
        phase1_paths: list[str] = []
        py_picked = 0
        for summary in py_ranked:
            if py_picked >= 16 or len(selected) >= 44:
                break
            if summary.path in available and summary.path not in selected:
                selected.add(summary.path)
                phase1_paths.append(summary.path)
                py_picked += 1
                yield summary.path, available[summary.path]
        js_picked = 0
        for summary in js_ranked:
            if js_picked >= 22 or len(selected) >= 44:
                break
            if summary.path in available and summary.path not in selected:
                selected.add(summary.path)
                phase1_paths.append(summary.path)
                js_picked += 1
                yield summary.path, available[summary.path]
        for p_src in phase1_paths:
            if len(selected) >= 52:
                break
            for partner_path in sorted(cross_partners.get(p_src, ()))[:2]:
                if len(selected) >= 52:
                    break
                if partner_path in available and partner_path not in selected:
                    selected.add(partner_path)
                    yield partner_path, available[partner_path]
        for summary in screen_summaries:
            if summary.risk_score <= 0 or len(selected) >= 52:
                break
            if summary.path in available and summary.path not in selected:
                selected.add(summary.path)
                yield summary.path, available[summary.path]
    # Sample across each sorted inventory when the whole set cannot fit.
    # Keep the existing runtime interleave and exhaust every queue if time permits.
    if report.coverage.eligible_files > MAX_FILES:
        for queue in (python, ecmascript):
            entries = [entry for entry in queue if entry.path not in selected]
            if len(entries) > 2:
                queue.clear()
                queue.extend(entries[:2])
                queue.append(entries[-1])
                ranges = deque([(2, len(entries) - 1)])
                while ranges:
                    lo, hi = ranges.popleft()
                    if lo < hi:
                        mid = (lo + hi) // 2
                        queue.append(entries[mid])
                        ranges.extend(((lo, mid), (mid + 1, hi)))
    while ecmascript or python:
        for queue in (ecmascript, python, ecmascript):
            if queue:
                entry = queue.popleft()
                if entry.path not in selected:
                    yield entry.path, entry


def _collect_dependencies(db, scan, report):
    paths = list(dict.fromkeys(item.location.path for item in report.hypotheses if item.state != "UNRESOLVED"))
    if not paths:
        return
    if len(paths) > 4:
        report.limitations.append("INCOMING_DEPENDENCY_ROOT_LIMIT")
    check_stop_requested()
    relationships = retrieve_source_locations(db, tenant=scan.owner_user_id, repository_url=scan.repository_url,
                                             revision=scan.commit_hash, scan_id=scan.id, anchor_texts=(),
                                             dependency_paths=paths[:4])
    # Projection-only edges have no call site. Do not invent a line or let
    # missing optional navigation metadata invalidate independently pinned facts.
    seen = set()
    for row in relationships["source_candidates"]:
        if row["channel"] != "RECORDED_INCOMING_EDGE":
            continue
        line = row.get("start_line")
        if type(line) is not int or line < 1:
            report.limitations.append("INCOMING_EDGE_LOCATION_UNAVAILABLE")
            continue
        site = (row["file_path"], line, row["relationship"])
        if site in seen:
            continue
        if len(seen) == 12:
            report.limitations.append("INCOMING_DEPENDENCY_RESULT_LIMIT")
            break
        seen.add(site)
        report.dependencies.append(RecordedDependency(
            path=redact_secrets(row["file_path"]), line=line, relationship=row["relationship"]))
    report.engines.append(EngineResult(engine="PINNED_INCOMING_DEPENDENCIES", status="EXECUTED",
                                      observations=len(report.dependencies)))
    if relationships["source_index_status"] != "AVAILABLE":
        report.limitations.extend(relationships["source_index_limitations"])


def _collect_python_slices(report, load, exists, deadline, importers):
    if not importers or not report.coverage.inventory_complete:
        return
    # A cross-module certificate requires an import. Retain the work even
    # when a candidate was too late for the bounded hypothesis display.
    candidates = {}
    for item in report.hypotheses:
        site = (item.location.path, item.location.start)
        if site[0] in importers:
            candidates.setdefault(site, _EVIDENCE_RANK[item.state])
    for event in report.engines:
        if event.engine == "PYTHON_PATH_INTERPRETER" and event.path in importers and event.anchor is not None:
            candidates.setdefault((event.path, event.anchor), 1 if event.observations else 2)
    if len(candidates) > MAX_DEPENDENCY_SLICES:
        report.limitations.append("PYTHON_DEPENDENCY_SLICE_LIMIT")
    # Round robin across files within each evidence tier.
    counts = {}
    priorities = {}
    for site, rank in candidates.items():
        key = (rank, site[0])
        counts[key] = counts.get(key, 0) + 1
        priorities[site] = (rank, counts[key])

    for path, line in sorted(candidates, key=priorities.get)[:MAX_DEPENDENCY_SLICES]:
        check_stop_requested()
        if time.monotonic() >= deadline:
            report.limitations.append("PYTHON_DEPENDENCY_SLICE_LIMIT")
            break
        certificate = cross_module_slice(path, line, load=load, exists=exists)
        check_stop_requested()
        valid = validate_certificate(certificate, path, line, importers[path].sha256)
        if valid:
            report.dependency_slices.append(DependencySlice(path=path, anchor=line, certificate=certificate))
        report.engines.append(EngineResult(engine="PYTHON_CROSS_MODULE_SLICE", path=path, anchor=line,
                                          status="EXECUTED", observations=len(certificate["sites"]) if valid else 0))


def _collect_imported_outputs(report, source, tree, verified, load, exists):
    from app.analysis.python_correctness import imported_observations, source_tree

    def acquire(path):
        raw = load(path)
        if raw is not None and verified.get(path, (None,))[0] in report.evidence:
            return source_tree(raw.decode("utf-8"))
        return None

    if source not in report.evidence or getattr(tree, "_source_sha256", None) != source.sha256:
        return
    for proof in imported_observations(source.path, tree, exists, acquire):
        code, line = proof["code"], proof["line"]
        target = proof["support"]
        reference, _ = verified[target["path"]]
        if reference.sha256 != target["sha256"] or reference.path != target["path"]:
            continue
        certificate = dict(proof, revision=report.revision, path=source.path, blob=source.blob,
                           sha256=source.sha256, dependency_blob=reference.blob)
        report.hypotheses[:] = [h for h in report.hypotheses
                                if (h.code, h.location.path, h.location.start) != (code, source.path, line)]
        report.hypotheses.append(Hypothesis(
            code=code, state="VERIFIED_STATIC_DEFECT", function=proof["function"],
            location=source.model_copy(update={"start": line, "end": line, "symbol": proof["function"]}),
            condition=replay_explanation(proof), witness={"certificate": certificate},
            dependency_lines=sorted({proof["contract"]["start"], target["binding"], *proof["returns"],
                                     *proof["traces"][0]} - {line}),
        ))
        _retain_hypotheses(report)
        report.candidate_assessments[:] = [a for a in report.candidate_assessments
                                           if (a.check, a.path, a.line) != (code, source.path, line)]
        _record_candidate(report, source.path, line, code, "VERIFIED", "ATTESTED_RETURN_CONTRADICTION",
                          stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "PATH_EXPLORED",
                                  "ANCHOR_REACHED", "WITNESS_GENERATED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED"))
        report.engines.append(EngineResult(engine="PYTHON_NUMERIC_REPLAY", path=source.path, anchor=line,
                                          status="EXECUTED", observations=1))


def _collect_guard_proofs(report, verified, load, exists, deadline):
    from app.analysis.python_correctness import source_tree

    importers = {}
    for source, raw in list(verified.values()):
        if source.language != "python":
            continue
        if time.monotonic() >= deadline:
            report.limitations.append("PYTHON_GUARD_PROOF_LIMIT")
            break
        try:
            tree = source_tree(raw.decode("utf-8"))
        except (SyntaxError, UnicodeError, RecursionError):
            continue
        if any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in tree.body):
            importers[source.path] = source
            _collect_imported_outputs(report, source, tree, verified, load, exists)
        if len(report.disprovals) >= MAX_DISPROVALS:
            report.limitations.append("PYTHON_GUARD_PROOF_LIMIT")
            continue
        proofs = guard_proofs(source.path, tree, load=load, exists=exists)
        for proof in proofs[:MAX_DISPROVALS - len(report.disprovals)]:
            references = []
            for site in proof.support:
                attested, _ = verified[site.path]
                if 1 <= site.line <= attested.end:
                    references.append(attested.model_copy(update={"start": site.line, "end": site.line}))
            if len(references) != len(proof.support) or not 1 <= proof.line <= source.end:
                continue
            function = redact_secrets(proof.function[:128])
            report.disprovals.append(OperationDisproval(
                code=proof.code, column=proof.column, assumption=proof.assumption, dependencies=references,
                location=source.model_copy(update={"start": proof.line, "end": proof.line, "symbol": function}),
            ))
            _record_candidate(report, source.path, proof.line, proof.code, "DISPROVED", "SOURCE_BOUND_GUARD_PROOF",
                              stages=("SOURCE_VERIFIED", "DISCOVERED", "SCOPE_RESOLVED", "DEPENDENCIES_SLICED",
                                      "SEMANTICALLY_MODELED", "EVIDENCE_ADMITTED"))
            report.engines.append(EngineResult(engine="PYTHON_GUARD_PROOF", path=source.path, anchor=proof.line,
                                              status="EXECUTED", observations=1))
    return importers


def _collect_compositional_causality(
    report,
    verified,
    deadline,
    *,
    tenant_id: str | None = None,
    repository_url: str | None = None,
):
    """Run compositional semantic, invariant, and verified counterfactual causal analysis over verified Python and JS/TS modules.

    Strictly fail-closed: gates EVERY conclusion across all 4 engines (invariants,
    compositional causality, cross-language contracts, and domain contracts) through
    unified `admit_causal_conclusion(...)` bound to acquired source bytes, repository,
    tenant, and verified replay witnesses.
    """
    from app.services.minimal_remediation import build_minimal_remediation

    parsed_modules: dict[str, ast.Module] = {}
    js_sources: dict[str, tuple[str, bytes]] = {}
    known_paths = set(verified.keys())
    existing_sites = {(h.code, h.location.path, h.location.start) for h in report.hypotheses}
    assessed_sites = {(a.path, a.line) for a in report.candidate_assessments if a.disposition in {"VERIFIED", "CONDITIONAL", "DISPROVED"}}
    proven_sites = {(h.location.path, h.location.start) for h in report.hypotheses if h.state == "VERIFIED_STATIC_DEFECT"}
    disproved_sites = {(d.code, d.location.path, d.location.start) for d in report.disprovals}
    prior_facts = get_revision_facts(
        report.snapshot or "",
        report.revision,
        tenant_id=tenant_id,
        repository_url=repository_url,
    )
    if isinstance(prior_facts.get("disproved_sites"), set):
        disproved_sites |= prior_facts["disproved_sites"]
    added = 0

    def _build_replay_witness(exp: Any, cf_meta: Any) -> dict[str, Any] | None:
        if not isinstance(cf_meta, dict) or cf_meta.get("replay_executed") is not True:
            return None
        w: dict[str, Any] = {}
        if isinstance(exp.triggering_condition, dict):
            w.update(exp.triggering_condition)
        for k in ("inputs", "witness_inputs", "trace", "steps", "sequence", "baseline_outcome",
                  "exception_type", "violated_assertion", "concrete_values", "counterexample",
                  "failing_sequence", "rounded_total", "exact_total", "stale_read", "mismatched_fields"):
            if k in cf_meta and cf_meta[k] is not None:
                w[k] = cf_meta[k]
        if not w and cf_meta.get("baseline_failed") is True:
            w["baseline_outcome"] = str(cf_meta.get("summary") or exp.observable_symptom or "FAILED")
        return w or None

    for path, (source, raw) in list(verified.items()):
        if source.language in {"javascript", "typescript", "tsx"}:
            js_sources[path] = (source.language, raw)
            continue
        if source.language != "python":
            continue
        if time.monotonic() >= deadline:
            break
        try:
            text = raw.decode("utf-8")
            tree = ast.parse(text)
        except (SyntaxError, UnicodeError, RecursionError):
            continue
        parsed_modules[path] = tree

        # Per-file structural invariant defects
        for inv in discover_invariant_defects(raw, source, report.revision):
            if (inv.code, source.path, inv.line) in existing_sites or (source.path, inv.line) in proven_sites:
                continue
            remediation = build_minimal_remediation(
                code=inv.code, state="CONDITIONAL", path=source.path,
                line=inv.line, function=inv.function, condition=inv.condition,
                dependency_lines=inv.dependency_lines, witness={"certificate": inv.certificate},
            ).to_dict()
            admission = admit_causal_conclusion(
                code=inv.code,
                revision=report.revision,
                expected_revision=report.revision,
                path=source.path,
                start_line=inv.line,
                end_line=inv.line,
                symbol=inv.function or source.path,
                blob=source.blob,
                sha256=source.sha256,
                source_bytes=raw,
                repository_url=repository_url,
                expected_repository_url=repository_url,
                tenant_id=tenant_id,
                expected_tenant_id=tenant_id,
                semantic_outcome="STATIC_OBSERVED",
                behavioral_obligation=inv.condition,
                triggering_state=inv.certificate,
                baseline_failed=True,
                verification_tier="STATIC_STRUCTURAL_OBSERVATION",
                replay_executed=False,
                claimed_state="CONDITIONAL",
                claimed_remediation_status=remediation.get("status"),
                disproved_sites=disproved_sites,
                remaining_assumptions=("Bounded static structural invariant analysis over single attested Python module.",),
            )
            if not admission.admitted:
                continue
            existing_sites.add((inv.code, source.path, inv.line))
            report.hypotheses.append(Hypothesis(
                code=inv.code,
                location=source.model_copy(update={"start": inv.line, "end": inv.line, "symbol": inv.function}),
                state="CONDITIONAL",
                function=inv.function,
                condition=inv.condition,
                dependency_lines=list(inv.dependency_lines),
                witness={
                    "certificate": inv.certificate,
                    "minimal_remediation": remediation,
                    "evidence_class": admission.evidence_class.value,
                    "authority_decision": admission.to_dict(),
                },
            ))
            _record_candidate(report, source.path, inv.line, inv.code, "CONDITIONAL", "INVARIANT_VIOLATION",
                              stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "EVIDENCE_ADMITTED"))
            added += 1

    if parsed_modules and time.monotonic() < deadline:
        explanations = analyze_workspace_causality(parsed_modules)
        for exp in explanations:
            fpath = str(exp.failure_location.get("path") or "")
            fline = int(exp.failure_location.get("line") or 1)
            rpath = str(exp.root_cause.get("path") or fpath)
            rline = int(exp.root_cause.get("line") or fline)
            if fpath not in verified:
                continue
            if (exp.defect_code, fpath, fline) in existing_sites or (fpath, fline) in proven_sites or (fpath, fline) in assessed_sites:
                continue
            if (exp.defect_code, fpath, fline) in disproved_sites:
                continue
            source, raw_src = verified[fpath]
            if not 1 <= fline <= source.end:
                continue
            func = redact_secrets(str(exp.failure_location.get("function") or "")[:128]) or None
            dep_lines = sorted({
                int(step["line"]) for step in exp.propagation_chain
                if step.get("path") == fpath and isinstance(step.get("line"), int) and step["line"] != fline
            })
            dep_paths = sorted({
                str(step.get("path"))
                for step in (exp.propagation_chain or ())
                if isinstance(step, dict) and isinstance(step.get("path"), str) and step.get("path")
            })
            exp_dict = exp.to_dict()
            remediation = build_minimal_remediation(
                code=exp.defect_code,
                state="CONDITIONAL",
                path=rpath,
                line=rline,
                function=str(exp.root_cause.get("function") or func or ""),
                condition=exp.violated_invariant,
                dependency_lines=dep_lines,
                witness=exp.triggering_condition,
            ).to_dict()
            cf_meta = exp.root_cause.get("counterfactual") if isinstance(exp.root_cause, dict) else {}
            cf_tier = str(cf_meta.get("verification_tier") or "OPERATIONAL_MODEL_ORACLE") if isinstance(cf_meta, dict) else "STATIC_STRUCTURAL_OBSERVATION"
            cf_replayed = bool(isinstance(cf_meta, dict) and cf_meta.get("replay_executed") is True)
            cf_base_failed = cf_meta.get("baseline_failed") if isinstance(cf_meta, dict) and "baseline_failed" in cf_meta else True
            assumptions = list(exp.uncertainty_resolution_plan or ()) or [
                "Bounded compositional static/replay scope over verified snapshot files."
            ]
            admission = admit_causal_conclusion(
                code=exp.defect_code,
                revision=report.revision,
                expected_revision=report.revision,
                path=fpath,
                start_line=fline,
                end_line=fline,
                symbol=func or str(exp.root_cause.get("function") or fpath),
                blob=source.blob,
                sha256=source.sha256,
                source_bytes=raw_src,
                repository_url=repository_url,
                expected_repository_url=repository_url,
                tenant_id=tenant_id,
                expected_tenant_id=tenant_id,
                dependency_bindings=dep_paths or None,
                known_paths=known_paths,
                semantic_outcome="INVARIANT_VIOLATED" if cf_replayed else "ABSTRACT_VIOLATED",
                behavioral_obligation=exp.violated_invariant or exp.observable_symptom,
                triggering_state=exp.triggering_condition or exp.observable_symptom,
                baseline_failed=bool(cf_base_failed),
                verification_tier=cf_tier,
                replay_executed=cf_replayed,
                replay_witness=_build_replay_witness(exp, cf_meta),
                claimed_state="CONDITIONAL",
                claimed_remediation_status=remediation.get("status"),
                disproved_sites=disproved_sites,
                remaining_assumptions=assumptions,
            )
            if not admission.admitted:
                continue
            existing_sites.add((exp.defect_code, fpath, fline))
            summary_cond = (
                f"{exp.observable_symptom}: {exp.violated_invariant} "
                f"Root cause at `{rpath}:{exp.root_cause.get('function')}` line {rline} "
                f"({exp.root_cause.get('causality_class')}, blame={exp.root_cause.get('blame')})."
            )
            report.hypotheses.append(Hypothesis(
                code=exp.defect_code,
                location=source.model_copy(update={"start": fline, "end": fline, "symbol": func}),
                state="CONDITIONAL",
                function=func,
                condition=redact_secrets(summary_cond),
                dependency_lines=dep_lines,
                witness={
                    **exp.triggering_condition,
                    "causal_explanation": exp_dict,
                    "minimal_remediation": remediation,
                    "evidence_class": admission.evidence_class.value,
                    "authority_decision": admission.to_dict(),
                },
            ))
            replayed = admission.evidence_class == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS
            stages = (
                ("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED")
                if replayed else
                ("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "OPERATIONAL_MODEL_VERIFIED", "EVIDENCE_ADMITTED")
            )
            _record_candidate(report, fpath, fline, exp.defect_code, "CONDITIONAL", "COMPOSITIONAL_CAUSAL_ANALYSIS",
                              stages=stages)
            added += 1

    if parsed_modules:
        report.engines.append(EngineResult(
            engine="COMPOSITIONAL_CAUSAL_ENGINE", status="EXECUTED", observations=added,
        ))
        _retain_hypotheses(report)

    if parsed_modules and js_sources and time.monotonic() < deadline:
        cross_exps, cross_unresolved = analyze_cross_language_contracts(parsed_modules, js_sources)
        cross_added = 0
        for exp in cross_exps:
            fpath = str(exp.failure_location.get("path") or "")
            fline = int(exp.failure_location.get("line") or 1)
            rpath = str(exp.root_cause.get("path") or fpath)
            rline = int(exp.root_cause.get("line") or fline)
            if fpath not in verified:
                continue
            if (exp.defect_code, fpath, fline) in existing_sites or (exp.defect_code, fpath, fline) in disproved_sites:
                continue
            source, raw_src = verified[fpath]
            if not 1 <= fline <= source.end:
                continue
            func = redact_secrets(str(exp.failure_location.get("function") or "")[:128]) or None
            remediation = build_minimal_remediation(
                code=exp.defect_code, state="CONDITIONAL", path=rpath, line=rline,
                function=str(exp.root_cause.get("function") or func or ""),
                condition=exp.violated_invariant, dependency_lines=[],
                witness=exp.triggering_condition,
            ).to_dict()
            cf_meta = exp.root_cause.get("counterfactual") if isinstance(exp.root_cause, dict) else {}
            cf_tier = str(cf_meta.get("verification_tier") or "OPERATIONAL_MODEL_ORACLE") if isinstance(cf_meta, dict) else "OPERATIONAL_MODEL_ORACLE"
            cf_replayed = bool(isinstance(cf_meta, dict) and cf_meta.get("replay_executed") is True)
            cf_base_failed = cf_meta.get("baseline_failed") if isinstance(cf_meta, dict) and "baseline_failed" in cf_meta else True
            assumptions = list(exp.uncertainty_resolution_plan or ()) or [
                "Bounded cross-language HTTP/schema contract analysis over verified snapshot files."
            ]
            admission = admit_causal_conclusion(
                code=exp.defect_code,
                revision=report.revision,
                expected_revision=report.revision,
                path=fpath,
                start_line=fline,
                end_line=fline,
                symbol=func or str(exp.root_cause.get("function") or fpath),
                blob=source.blob,
                sha256=source.sha256,
                source_bytes=raw_src,
                repository_url=repository_url,
                expected_repository_url=repository_url,
                tenant_id=tenant_id,
                expected_tenant_id=tenant_id,
                known_paths=known_paths,
                semantic_outcome="CONTRACT_VIOLATED",
                behavioral_obligation=exp.violated_invariant or exp.observable_symptom,
                triggering_state=exp.triggering_condition or exp.observable_symptom,
                baseline_failed=bool(cf_base_failed),
                verification_tier=cf_tier,
                replay_executed=cf_replayed,
                replay_witness=_build_replay_witness(exp, cf_meta),
                claimed_state="CONDITIONAL",
                claimed_remediation_status=remediation.get("status"),
                disproved_sites=disproved_sites,
                remaining_assumptions=assumptions,
            )
            if not admission.admitted:
                continue
            existing_sites.add((exp.defect_code, fpath, fline))
            summary_cond = (
                f"{exp.observable_symptom}: {exp.violated_invariant} "
                f"Root cause at `{rpath}` line {rline} ({exp.root_cause.get('causality_class')})."
            )
            report.hypotheses.append(Hypothesis(
                code=exp.defect_code,
                location=source.model_copy(update={"start": fline, "end": fline, "symbol": func}),
                state="CONDITIONAL", function=func, condition=redact_secrets(summary_cond),
                dependency_lines=[],
                witness={
                    **exp.triggering_condition,
                    "causal_explanation": exp.to_dict(),
                    "minimal_remediation": remediation,
                    "evidence_class": admission.evidence_class.value,
                    "authority_decision": admission.to_dict(),
                },
            ))
            _record_candidate(report, fpath, fline, exp.defect_code, "CONDITIONAL", "CROSS_LANGUAGE_CONTRACT_MISMATCH",
                              stages=("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "COUNTERFACTUAL_CHECKED", "EVIDENCE_ADMITTED"))
            cross_added += 1
        if cross_unresolved:
            report.limitations.append("CROSS_LANGUAGE_DYNAMIC_BOUNDARY_UNRESOLVED")
            for u in cross_unresolved[:4]:
                if u.get("path") in verified and isinstance(u.get("line"), int):
                    _record_candidate(report, u["path"], u["line"], "CROSS_LANGUAGE_CONTRACT", "UNRESOLVED",
                                      str(u.get("reason") or "DYNAMIC_URL_UNRESOLVED"),
                                      stages=("SOURCE_VERIFIED", "DISCOVERED"))
        report.engines.append(EngineResult(
            engine="CROSS_LANGUAGE_CONTRACT_ENGINE", status="EXECUTED", observations=cross_added,
        ))
        if cross_added:
            _retain_hypotheses(report)

    # Generalized domain-contract engines: fallback/primary enum divergence, silent invalid-input drops, unit mismatches
    if (parsed_modules or js_sources) and time.monotonic() < deadline:
        domain_exps = [
            *analyze_fallback_and_enum_contracts(parsed_modules, js_sources),
            *detect_silent_invalid_input_drops(parsed_modules, js_sources),
            *(detect_unit_representation_mismatches(parsed_modules) if parsed_modules else ()),
        ]
        domain_added = 0
        for exp in domain_exps:
            fpath = str(exp.failure_location.get("path") or "")
            fline = int(exp.failure_location.get("line") or 1)
            rpath = str(exp.root_cause.get("path") or fpath)
            rline = int(exp.root_cause.get("line") or fline)
            if fpath not in verified:
                continue
            if (exp.defect_code, fpath, fline) in existing_sites or (exp.defect_code, fpath, fline) in disproved_sites:
                continue
            source, raw_src = verified[fpath]
            if not 1 <= fline <= source.end:
                continue
            func = redact_secrets(str(exp.failure_location.get("function") or "")[:128]) or None
            remediation = build_minimal_remediation(
                code=exp.defect_code, state="CONDITIONAL", path=rpath, line=rline,
                function=str(exp.root_cause.get("function") or func or ""),
                condition=exp.violated_invariant, dependency_lines=[],
                witness=exp.triggering_condition,
            ).to_dict()
            cf_meta = exp.root_cause.get("counterfactual") if isinstance(exp.root_cause, dict) else {}
            cf_tier = str(cf_meta.get("verification_tier") or "OPERATIONAL_MODEL_ORACLE") if isinstance(cf_meta, dict) else "OPERATIONAL_MODEL_ORACLE"
            cf_replayed = bool(isinstance(cf_meta, dict) and cf_meta.get("replay_executed") is True)
            cf_base_failed = cf_meta.get("baseline_failed") if isinstance(cf_meta, dict) and "baseline_failed" in cf_meta else True
            assumptions = list(exp.uncertainty_resolution_plan or ()) or [
                "Bounded domain contract analysis over verified snapshot files."
            ]
            admission = admit_causal_conclusion(
                code=exp.defect_code,
                revision=report.revision,
                expected_revision=report.revision,
                path=fpath,
                start_line=fline,
                end_line=fline,
                symbol=func or str(exp.root_cause.get("function") or fpath),
                blob=source.blob,
                sha256=source.sha256,
                source_bytes=raw_src,
                repository_url=repository_url,
                expected_repository_url=repository_url,
                tenant_id=tenant_id,
                expected_tenant_id=tenant_id,
                known_paths=known_paths,
                semantic_outcome="CONTRACT_VIOLATED",
                behavioral_obligation=exp.violated_invariant or exp.observable_symptom,
                triggering_state=exp.triggering_condition or exp.observable_symptom,
                baseline_failed=bool(cf_base_failed),
                verification_tier=cf_tier,
                replay_executed=cf_replayed,
                replay_witness=_build_replay_witness(exp, cf_meta),
                claimed_state="CONDITIONAL",
                claimed_remediation_status=remediation.get("status"),
                disproved_sites=disproved_sites,
                remaining_assumptions=assumptions,
            )
            if not admission.admitted:
                continue
            existing_sites.add((exp.defect_code, fpath, fline))
            summary_cond = (
                f"{exp.observable_symptom}: {exp.violated_invariant} "
                f"Root cause at `{rpath}:{exp.root_cause.get('function') or 'module'}` line {rline} "
                f"({exp.root_cause.get('causality_class')}, blame={exp.root_cause.get('blame')})."
            )
            report.hypotheses.append(Hypothesis(
                code=exp.defect_code,
                location=source.model_copy(update={"start": fline, "end": fline, "symbol": func}),
                state="CONDITIONAL", function=func, condition=redact_secrets(summary_cond),
                dependency_lines=[],
                witness={
                    **exp.triggering_condition,
                    "causal_explanation": exp.to_dict(),
                    "minimal_remediation": remediation,
                    "evidence_class": admission.evidence_class.value,
                    "authority_decision": admission.to_dict(),
                },
            ))
            replayed = admission.evidence_class == EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS
            stages = (
                ("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "WITNESS_REPLAYED", "EVIDENCE_ADMITTED")
                if replayed else
                ("SOURCE_VERIFIED", "DISCOVERED", "SEMANTICALLY_MODELED", "OPERATIONAL_MODEL_VERIFIED", "EVIDENCE_ADMITTED")
            )
            _record_candidate(report, fpath, fline, exp.defect_code, "CONDITIONAL", "DOMAIN_CONTRACT_ANALYSIS",
                              stages=stages)
            domain_added += 1
        report.engines.append(EngineResult(
            engine="DOMAIN_CONTRACT_ENGINE", status="EXECUTED", observations=domain_added,
        ))
        if domain_added:
            _retain_hypotheses(report)


def _remaining(entries, report, previous):
    """Reuse scheduling progress only, never a prior claim or source certificate."""
    coverage = report.coverage
    digest = canonical_request_digest({"version": 1, "snapshot": report.snapshot, "revision": report.revision,
                                       "paths": [path for path, _ in entries]})
    coverage.plan_digest = digest
    mask = 0
    start = 0
    if previous is not None:
        prior = previous.coverage
        bits = int(prior.dispatched_mask, 16)
        if (previous.snapshot == report.snapshot and previous.revision == report.revision
                and prior.scope == coverage.scope == "repository" and prior.plan_digest == digest
                and prior.next_position < len(entries) == prior.eligible_files and bits.bit_length() <= len(entries)
                and bits.bit_count() == prior.previously_dispatched + prior.dispatched_files
                and prior.pending_files == len(entries) - bits.bit_count()):
            mask = bits
            start = prior.next_position
        else:
            report.limitations.append("INVESTIGATION_FRONTIER_INVALIDATED")
    coverage.previously_dispatched = mask.bit_count()
    coverage.pending_files = len(entries) - coverage.previously_dispatched
    coverage.dispatched_mask = format(mask, "x")
    for offset in range(len(entries)):
        position = (start + offset) % len(entries)
        if not mask & (1 << position):
            path, entry = entries[position]
            coverage.next_position = (position + 1) % len(entries)
            yield position, path, entry


def investigate(db, scan, investigation_id: str, target: SourceTarget | None = None, *, previous=None) -> CausalInvestigation:
    report = CausalInvestigation(investigation_id=investigation_id, revision=scan.commit_hash,
                                limitations=["BOUNDED_STATIC_CORRECTNESS", "APPLICATION_IMPACT_AND_INCIDENT_SEVERITY_UNVERIFIED"])
    deadline = time.monotonic() + MAX_SECONDS
    verified = {}
    attempted = set()
    large_bytes = 0
    stage = "snapshot_pin"
    try:
        report.snapshot = _pinned_snapshot(db, scan)
        if not report.snapshot:
            report.limitations.append("SEALED_SCAN_PIN_UNAVAILABLE")
            return report
        stage = "snapshot_acquisition"
        with open_verified_index(db, scan, report.snapshot) as (index, root):
            def read_source(path, entry):
                nonlocal large_bytes
                if path in attempted:
                    return None
                size = entry.size_bytes if entry else 0
                if (0 < size <= MAX_CAUSAL_FILE_BYTES and report.coverage.analyzed_bytes + size > MAX_BYTES
                        or MAX_FILE_BYTES < size <= MAX_CAUSAL_FILE_BYTES and large_bytes + size > MAX_LARGE_SOURCE_BYTES):
                    report.limitations.append("INVESTIGATION_SOURCE_BYTE_LIMIT")
                    return None
                attempted.add(path)
                report.coverage.examined_files += 1
                if MAX_FILE_BYTES < size <= MAX_CAUSAL_FILE_BYTES:
                    large_bytes += size
                try:
                    evidence, raw = read_verified_file(index, root, path, max_bytes=MAX_CAUSAL_FILE_BYTES)
                except SourceReadError as exc:
                    code = source_failure_code(exc)
                    report.limitations.append(code)
                    report.diagnostics.append(InvestigationDiagnostic(
                        stage="source_attestation", code=code, path=redact_secrets(path)))
                    return None
                report.coverage.verified_files += 1
                report.coverage.analyzed_bytes += len(raw)
                report.evidence.append(evidence)
                if evidence.path == path:
                    verified[path] = (evidence, raw)
                return evidence, raw

            def load(path):
                check_stop_requested()
                if path not in verified and report.coverage.examined_files < MAX_FILES and time.monotonic() < deadline:
                    read_source(path, index.file_entry(path))
                item = verified.get(path)
                return item[1] if item else None

            def exists(path):
                check_stop_requested()
                return index.inventory.path_entry(root, path) is not None

            report.coverage.inventory_complete = index.snapshot().coverage.get("inventory_complete") is True
            if not report.coverage.inventory_complete:
                report.limitations.append("SEALED_INVENTORY_INCOMPLETE")
            stage = "sealed_inventory"
            entries = list(_eligible_entries(index, db, scan, target, report))
            for position, path, entry in _remaining(entries, report, previous):
                check_stop_requested()
                if time.monotonic() >= deadline or report.coverage.examined_files >= MAX_FILES:
                    report.coverage.next_position = position
                    report.limitations.append("INVESTIGATION_TIME_OR_FILE_LIMIT")
                    break
                stage = "source_attestation"
                acquired = read_source(path, entry)
                if acquired is None:
                    continue
                evidence, raw = acquired
                stage = "reasoning"
                _analyze_file(evidence, raw, report)
                report.coverage.pending_files -= 1
                report.coverage.dispatched_mask = format(int(report.coverage.dispatched_mask, 16) | (1 << position), "x")
                stage = "sealed_inventory"
            if report.coverage.inventory_complete:
                stage = "guard_proof"
                importers = _collect_guard_proofs(report, verified, load, exists, deadline)
                stage = "compositional_causality"
                _collect_compositional_causality(
                    report, verified, deadline,
                    tenant_id=str(getattr(scan, "owner_user_id", None) or "legacy-local"),
                    repository_url=getattr(scan, "repository_url", None),
                )
                stage = "dependency_slice"
                _collect_python_slices(report, load, exists, deadline, importers)
            elif verified:
                stage = "compositional_causality"
                _collect_compositional_causality(
                    report, verified, deadline,
                    tenant_id=str(getattr(scan, "owner_user_id", None) or "legacy-local"),
                    repository_url=getattr(scan, "repository_url", None),
                )
        stage = "dependency_lookup"
        _collect_dependencies(db, scan, report)
        stage = "snapshot_recheck"
        if _pinned_snapshot(db, scan) != report.snapshot:
            raise SourceReadError("SCAN_PIN_CHANGED")
    except AUTHORITY_ERRORS as exc:
        report.coverage = InvestigationCoverage()
        report.evidence.clear()
        report.hypotheses.clear()
        report.disprovals.clear()
        report.dependencies.clear()
        report.dependency_slices.clear()
        report.engines.clear()
        report.candidate_assessments.clear()
        code = source_failure_code(exc)
        report.limitations.append(code)
        driver_error = exc.orig if isinstance(exc, DBAPIError) else None
        driver_code = getattr(driver_error, "sqlite_errorname", None) or getattr(driver_error, "sqlstate", None)
        if not isinstance(driver_code, str) or not re.fullmatch(r"SQLITE_[A-Z0-9_]{1,40}|[A-Z0-9]{5}", driver_code):
            driver_code = None
        report.diagnostics.append(InvestigationDiagnostic(stage=stage, code=code, driver_code=driver_code))
        logger.warning("Causal investigation withheld evidence: stage=%s code=%s error=%s driver_code=%s",
                       stage, code, type(exc).__name__, driver_code)
    if not report.evidence:
        report.limitations.append("NO_VERIFIED_SOURCE_EXAMINED")
    report.limitations = list(dict.fromkeys(report.limitations))
    states = {item.state for item in report.hypotheses}
    if "VERIFIED_STATIC_DEFECT" in states:
        report.status = "VERIFIED_STATIC_DEFECT"
    elif "CONDITIONAL" in states:
        report.status = "CONDITIONAL"
    return report


def submit_investigation(db, chat, turn_id: str, target: SourceTarget | None = None, *,
                         retry_of: str | None = None, continue_from: str | None = None, batch=None):
    settings = get_settings()
    if not causal_investigation_allowed(settings):
        raise ValueError("Causal investigation requires the opt-in development preview or verified production boundary.")
    scope = {"chat": chat.id, "scan": chat.scan_id, "revision": chat.revision, "turn": turn_id,
             "objective": "APPLICATION_CORRECTNESS", "target": target.model_dump() if target else None}
    if retry_of:
        scope["retry_of"] = retry_of
    if continue_from:
        scope["continue_from"] = continue_from
    if batch is not None and target is None:
        scope["batch"] = batch
    digest = canonical_request_digest(scope)
    return WorkSubmissionService(settings).submit(
        db, tenant_id=chat.owner_user_id, actor_id=chat.owner_user_id, request_id=str(uuid4()),
        work_kind=WorkKind.CAUSAL_INVESTIGATION, resource_type=WorkKind.CAUSAL_INVESTIGATION.value,
        resource_id=deterministic_resource_id(chat.owner_user_id, "causal-investigation", digest),
        request_payload=scope, idempotency_key=digest, resource_profile=ResourceProfile.CHANGE_ANALYSIS,
        budget=RequestBudget(max_wall_clock_seconds=180), max_attempts=2,
    ).result


def investigation_result(db, work, scan) -> CausalInvestigation | None:
    if work.state != "SUCCEEDED":
        return None
    try:
        result = CausalInvestigation.model_validate(work.outcome_detail)
        if result.investigation_id != work.id or result.revision != scan.commit_hash:
            return None
        if result.snapshot and result.evidence and _pinned_snapshot(db, scan) != result.snapshot:
            return None
        return result
    except (ValidationError, *AUTHORITY_ERRORS):
        return None


def combined_investigation(reports):
    """Display projection only. Keep individual certificates in their original jobs."""
    view = reports[-1].model_copy()
    coverage = view.coverage = view.coverage.model_copy()
    coverage.previously_dispatched = 0
    for field in ("dispatched_files", "omitted_hypotheses", "omitted_candidates", "skipped_path_anchors",
                  "unmodeled_functions", "unresolved_candidates", "analyzed_bytes", "examined_files"):
        setattr(coverage, field, sum(getattr(r.coverage, field) for r in reports))
    coverage.screened_files = max((r.coverage.screened_files for r in reports), default=0)
    coverage.inventory_complete = all(r.coverage.inventory_complete for r in reports)
    sources = {(s.path, s.blob): s for r in reports for s in r.evidence}
    view.evidence = list(sources.values())
    coverage.verified_files = len(sources)
    unique = {}
    for r in reports:
        for h in r.hypotheses:
            unique.setdefault((h.location.path, h.location.blob, h.location.start, h.code, h.state, h.condition), h)
    ranked = sorted(unique.values(), key=lambda h: _EVIDENCE_RANK[h.state])
    view.hypotheses = ranked[:MAX_HYPOTHESES]
    coverage.omitted_hypotheses += len(ranked) - len(view.hypotheses)
    view.status = min((r.status for r in reports), key=lambda s: _EVIDENCE_RANK.get(s, 2))
    view.limitations = list(dict.fromkeys(reason for r in reports for reason in r.limitations))
    for field, limit in (("dependencies", 12), ("dependency_slices", MAX_DEPENDENCY_SLICES),
                         ("disprovals", MAX_DISPROVALS), ("engines", 12)):
        items = {}
        for batch in reports:
            for item in getattr(batch, field):
                items.setdefault(item.model_dump_json(), item)
                if len(items) > limit:
                    break
            if len(items) > limit:
                view.limitations.append(f"COMBINED_{field.upper()}_LIMIT")
                break
        setattr(view, field, list(items.values())[:limit])
    return view


def schedule_next_batch(db, work):
    """Link the next bounded job in the same transaction as successful completion."""
    from app.models.repository_chat import RepositoryChatModel

    payload = work.request_payload
    batch = payload.get("batch") if isinstance(payload, dict) else None
    if type(batch) is not int or not 0 <= batch < MAX_BATCHES - 1 or payload.get("target"):
        return
    scan = source_review_scope(db, work)
    report = investigation_result(db, work, scan) if scan else None
    if (not report or report.coverage.scope != "repository" or not report.coverage.pending_files
            or not report.coverage.dispatched_files or not report.snapshot
            or "INVESTIGATION_FRONTIER_INVALIDATED" in report.limitations):
        return
    chat = db.get(RepositoryChatModel, payload["chat"])
    try:
        child = submit_investigation(db, chat, payload["turn"], continue_from=work.id, batch=batch + 1)
    except (NewWorkPaused, WorkPolicyViolation, ValueError):
        # Preserve the completed batch when policy no longer admits new work.
        return
    work.outcome_detail = {**work.outcome_detail, "next_job_id": child.work_item_id}


def retry_investigation(db, chat, scan, work):
    """A verification follow-up can retry one transient read failure at the same scope."""
    if work is None or work.request_payload.get("retry_of"):
        return None
    report = investigation_result(db, work, scan)
    transient = {"SOURCE_INDEX_QUERY_TIMEOUT", "SOURCE_DATABASE_CONTENTION", "SOURCE_INVALID_TRANSACTION", "SOURCE_INDEX_READ_FAILED"}
    if report is None or report.evidence or not transient.intersection(report.limitations):
        return None
    turn = work.request_payload.get("turn")
    if not isinstance(turn, str):
        return None
    target = work.request_payload.get("target")
    scope = SourceTarget.model_validate(target) if target else None
    return submit_investigation(db, chat, turn, scope, retry_of=work.id)


def run_investigation_job(claim):
    from app.execution.dispatcher import DomainWorkFailed, WorkHandlerResult

    kind = WorkKind.CAUSAL_INVESTIGATION.value
    assert_current_claim(work_kind=kind, resource_id=claim.resource_id, tenant_id=claim.tenant_id, required=True)
    with new_execution_session() as db:
        work = db.get(WorkItemModel, claim.work_item_id)
        scan = source_review_scope(db, work) if work is not None and work.tenant_id == claim.tenant_id else None
        settings = get_settings()
        if scan is None or not causal_investigation_allowed(settings):
            raise DomainWorkFailed(FailureCode.SNAPSHOT_POLICY_VIOLATION, "Investigation scope is unavailable.", retryable=False)
        request_target = work.request_payload.get("target")
        target = SourceTarget.model_validate(request_target) if request_target else None
        previous = None
        if parent := work.request_payload.get("continue_from"):
            prior = db.get(WorkItemModel, parent)
            if (target is None and prior and prior.work_kind == kind and prior.tenant_id == work.tenant_id
                    and isinstance(prior.request_payload, dict)
                    and all(prior.request_payload.get(key) == work.request_payload.get(key)
                            for key in ("scan", "revision", "chat", "target"))):
                previous = investigation_result(db, prior, scan)
            if previous is None or previous.coverage.scope != "repository" or not previous.coverage.pending_files:
                raise DomainWorkFailed(FailureCode.SNAPSHOT_POLICY_VIOLATION, "Continuation unavailable.", retryable=False)
        report = investigate(db, scan, work.id, target, previous=previous)
        check_stop_requested()
        return WorkHandlerResult(outcome=DomainOutcome.BOUNDED if report.evidence else DomainOutcome.DEGRADED,
                                 coverage_summary=report.coverage.model_dump(),
                                 outcome_detail=report.model_dump(mode="json"))
