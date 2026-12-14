"""Optional scan-time source replay and bounded slice, without retaining source.

Only an existing sealed index and the canonical finding's exact byte digest
can admit source. Replay is a repeat of the established deterministic detector,
not an independent runtime experiment or a new finding verdict.
"""
import ast
import hashlib
import json
import re

from app.agent_runtime.deepresolve_slice import MAX_AST, MAX_DEPTH, MAX_SITES, MAX_SOURCE, backward_slice

from app.agent_runtime.deepresolve_module_slice import cross_module_slice, validate_certificate, valid_path
from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness
from app.agent_runtime.deepresolve_protocol import find_protocol_witness, valid_protocol_witness
from app.agent_runtime.deepresolve_concurrency import find_concurrency_witness, valid_concurrency_witness
from app.agent_runtime.deepresolve_workflow_fact import (WORKFLOW_SOURCE, WORKFLOW_RULE,
    mutable_reference, valid_workflow_path)

MAX_REPLAY_AST = 16_000
SOURCE = "repolens-python-correctness"
EXPLANATIONS = {
    "PYTHON_DUPLICATE_BINDING": "Python compilation rejects the repeated binding at this location before module execution.",
    "ROUNDING_UNIT_BOUNDARY": "The source-only numeric witness reproduced a rounded value reaching its unit boundary while retaining the previous unit.",
    "ASYNC_BLOCKING_CALL": "The source-only detector reproduced a synchronous sleep inside an async function.",
    "UNAWAITED_ASYNC_CALL": "The source-only detector reproduced a discarded coroutine call.",
    "ASYNC_ITERATOR_FACTORY": "The iterator factory produces a coroutine where Python 3.7+ requires an async iterator.",
    "COROUTINE_PROTOCOL_RETURN": "A method compiled as a coroutine violates an immediate Python protocol return requirement.",
    "DOCUMENTED_RANGE_REDUCTION": "Bounded replay of a fresh instance disagreed with its documented range reduction.",
    "LITERAL_DOCUMENTED_EXAMPLE": "Two source replays agree on the uncaught arithmetic fault for a documented call.",
    "SINGLE_SAMPLE_INTERVAL": "The same clock reading reaches both operands of the first elapsed interval.",
    "DOCUMENTED_POLYNOMIAL_INTERPOLATION": "A horizontal translation preserves the documented fit but reaches division by zero.",
    "UNBOUNDED_RECURSIVE_PATH": "The reachable recursive edge preserves its guards at every depth.",
    "ITERATOR_OVERWRITES_UPDATE": "The next iteration overwrote the new index before any read.",
    "INTEGER_REDUCTION_BOUNDARY": "Both primitive replay paths reached the same zero divisor at an integer boundary.",
    "MUTABLE_DEFAULT_MUTATION": "The source-only detector reproduced mutation of a mutable default argument.",
    "BROAD_EXCEPTION_SWALLOW": "The source-only detector reproduced a broad exception handler that discards errors.",
}


def eligible_source_path(path):
    return valid_path(path) or valid_workflow_path(path)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def build_proof(source, evidence, *, revision, detector_kind, source_tool, detector_id, module_loader=None, module_exists=None):
    if not isinstance(source, bytes) or not 0 < len(source) <= MAX_SOURCE:
        return None
    try:
        notes = json.loads(evidence.context_notes)
        text = source.decode("utf-8")
        lines = text.splitlines()
        line = evidence.start_line
        if (not isinstance(notes, dict) or notes.get("schema_version") != "repository-evidence/1.0"
                or notes.get("commit_sha") != revision or notes.get("file_path") != evidence.file_path
                or type(line) is not int or not 1 <= line <= len(lines) or evidence.end_line != line
                or notes.get("start_line") != line or notes.get("end_line") != line
                or notes.get("file_sha256") != digest(source) or "\x00" in text
                or lines[line - 1] != evidence.code_snippet
                or notes.get("snippet_sha256") != digest(evidence.code_snippet.encode("utf-8"))):
            return None
        if valid_workflow_path(evidence.file_path):
            if (detector_kind != "static_scanner" or source_tool != WORKFLOW_SOURCE
                    or detector_id != WORKFLOW_RULE or not mutable_reference(text, line)):
                return None
            return {"version": 1, "evidence_id": str(evidence.id), "file_sha256": digest(source),
                    "snippet_digest": notes["snippet_sha256"], "context_digest": digest(evidence.context_notes.encode("utf-8")),
                    "line_count": len(lines), "replay_rule": None, "slice_sites": [], "workflow_rule": WORKFLOW_RULE}
        tree = ast.parse(text)
        node_count = sum(1 for _ in ast.walk(tree))
        eligible_replay = detector_kind == "static_scanner" and source_tool == SOURCE and detector_id in EXPLANATIONS
        if node_count > (MAX_REPLAY_AST if eligible_replay else MAX_AST):
            return None
        replay_rule = None
        if eligible_replay:
            if detector_id == "PYTHON_DUPLICATE_BINDING":
                from app.analysis.python_correctness import binding_findings
                facts = binding_findings(evidence.file_path, tree, verified_text=text)
            else:
                from app.analysis.python_correctness import python_correctness_findings
                facts = python_correctness_findings(evidence.file_path, tree)
            matches = [item for item in facts
                       if item.detector_id == detector_id and item.source_tool == SOURCE
                       and item.evidence.file_path == evidence.file_path
                       and item.evidence.start_line == item.evidence.end_line == line]
            if len(matches) == 1:
                replay_rule = detector_id
        sites = backward_slice(text, line) if node_count <= MAX_AST else ()
        cross = (cross_module_slice(evidence.file_path, line, load=module_loader, exists=module_exists)
                 if node_count <= MAX_AST and module_loader is not None and module_exists is not None else None)
        witness = find_witness(text, line) if node_count <= MAX_AST else None
        protocol = find_protocol_witness(text, line) if node_count <= MAX_AST else None
        concurrency = find_concurrency_witness(text, line) if node_count <= MAX_AST else None
        if not replay_rule and not sites and not cross and not witness and not protocol and not concurrency:
            return None
        return {"version": 1, "evidence_id": str(evidence.id), "file_sha256": digest(source),
                "snippet_digest": notes["snippet_sha256"], "context_digest": digest(evidence.context_notes.encode("utf-8")),
                "line_count": len(lines), "replay_rule": replay_rule,
                "slice_sites": [{"line": site.line, "context": [list(call) for call in site.context]} for site in sites],
                **({"cross_module": cross} if cross is not None else {}),
                **({"path_witness": witness} if witness is not None else {}),
                **({"protocol_witness": protocol} if protocol is not None else {}),
                **({"concurrency_witness": concurrency} if concurrency is not None else {})}
    except (AttributeError, ValueError, TypeError, RecursionError, SyntaxError, ArithmeticError, KeyError, IndexError):
        return None


def from_index(index, finding, *, tenant, repository_url, revision):
    """Read one bounded passive Git object from the original scan's sealed catalog."""
    if index is None or len(finding.evidences) != 1:
        return None
    evidence = finding.evidences[0]
    path = evidence.file_path
    if not eligible_source_path(path):
        return None
    try:
        if (index.building or index.tenant_id != tenant or index.repository_url != repository_url
                or index.commit_sha != revision):
            return None
        snapshot = index.snapshot()
        if snapshot.status != "SEALED" or snapshot.commit_sha != revision or snapshot.policy_digest != index.producer:
            return None
        def load(target):
            if not eligible_source_path(target) or index.snapshot_id != snapshot.id:
                return None
            entry = index.file_entry(target)
            projection = index.file_projection(target)
            if (entry is None or projection is None or entry.path != target or entry.mode not in ("100644", "100755")
                    or not 0 <= entry.size_bytes <= MAX_SOURCE or entry.projection_id != projection.id):
                return None
            data = index.inventory.read_object(entry.object_id, kind="blob", max_bytes=MAX_SOURCE)
            if len(data) != entry.size_bytes or digest(data) != projection.content_hash:
                return None
            return data

        source = load(path)
        if source is None:
            return None
        return build_proof(source, evidence, revision=revision, detector_kind=finding.detector_kind,
                           source_tool=finding.source_tool, detector_id=finding.detector_id,
                           module_loader=lambda target: source if target == path else load(target),
                           module_exists=lambda target: valid_path(target) and index.snapshot_id == snapshot.id
                           and index.file_entry(target) is not None)
    except (AttributeError, OSError, RuntimeError, ValueError, TypeError, KeyError):
        return None


def apply_proof(result, proof, *, expected, location, detector_kind, source_tool, detector_id, rule_id, finding_ref, evidence_ref):
    """Validate an immutable recorded certificate; never promote a finding verdict."""
    if not isinstance(proof, dict) or type(proof.get("version")) is not int or proof["version"] != 1:
        return
    if (proof.get("evidence_id") != expected.get("evidence_id")
            or proof.get("snippet_digest") != expected.get("snippet_digest")
            or proof.get("context_digest") != expected.get("context_digest")
            or not isinstance(proof.get("file_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", proof["file_sha256"])
            or type(proof.get("line_count")) is not int or not 1 <= proof["line_count"] <= MAX_SOURCE
            or location.start_line != location.end_line or not 1 <= location.start_line <= proof["line_count"]):
        return
    sites = proof.get("slice_sites")
    if not isinstance(sites, list) or len(sites) > MAX_SITES:
        return
    seen = set()
    for site in sites:
        if (not isinstance(site, dict) or type(site.get("line")) is not int
                or not 1 <= site["line"] <= proof["line_count"] or not isinstance(site.get("context"), list)
                or len(site["context"]) > MAX_DEPTH):
            return
        for call in site["context"]:
            if (not isinstance(call, list) or len(call) != 2 or any(type(n) is not int for n in call)
                    or not 1 <= call[0] <= proof["line_count"] or not 0 <= call[1] <= MAX_SOURCE):
                return
        key = (site["line"], tuple(tuple(call) for call in site["context"]))
        if key in seen:
            return
        seen.add(key)
    if sites and (location.start_line, ()) not in seen:
        return
    if sites:
        result["source_slice"] = {"file_path": location.file_path, "sites": sites,
                                  "ref": finding_ref + ":source_proof", "kind": "CLOSED_PYTHON_VALUE_DEPENDENCE"}
    cross = proof.get("cross_module")
    if validate_certificate(cross, location.file_path, location.start_line, proof["file_sha256"]):
        result["cross_module_slice"] = {"sites": cross["sites"], "ref": finding_ref + ":source_proof",
                                        "kind": "CLOSED_WORLD_PYTHON_VALUE_DEPENDENCE"}
        if cross.get("control_flow") == "BOUNDED_BRANCH_UNION":
            result["cross_module_slice"]["control_flow"] = cross["control_flow"]
            result["limitations"] = sorted(set(result["limitations"]) | {"BRANCH_UNION_NOT_FEASIBILITY_PROOF"})
    witness = proof.get("path_witness")
    if valid_witness(witness, location.start_line, proof["line_count"]):
        result["conditional_failure"] = {**witness, "file_path": location.file_path,
                                         "ref": finding_ref + ":source_proof",
                                         "kind": "BOUNDED_PRIMITIVE_PATH_WITNESS"}
        result["limitations"] = sorted(set(result["limitations"]) | {"CONDITIONAL_INPUT_ONLY", "NO_INCIDENT_CAUSALITY"}
                                       | ({"ASSERTIONS_ENABLED_ASSUMPTION"} if witness["code"] == "ASSERTION_FAILED" else set())
                                       | ({"BOUNDED_LOOP_PATH"} if "loop_headers" in witness else set())
                                       | ({"RECORDED_HANDLED_EXCEPTIONS"} if "handled_faults" in witness else set())
                                       | ({"BOUNDED_FINALIZER_PATH"} if "finalizer_entries" in witness else set())
                                       | ({"Z3_CANDIDATE_CONCRETE_REPLAY"} if witness.get("candidate_solver") == "Z3_NATIVE" else set()))
    protocol = proof.get("protocol_witness")
    if "conditional_failure" not in result and valid_protocol_witness(protocol, location.start_line, proof["line_count"]):
        result["conditional_failure"] = {**protocol, "file_path": location.file_path,
                                         "ref": finding_ref + ":source_proof",
                                         "kind": "BOUNDED_RESOURCE_PROTOCOL_WITNESS"}
        result["limitations"] = sorted(set(result["limitations"]) | {"CONDITIONAL_INPUT_ONLY", "NO_INCIDENT_CAUSALITY",
            "STANDARD_LIBRARY_BINDINGS_ASSUMPTION", "LOCAL_RESOURCE_PROTOCOL_ONLY"}
            | ({"LEGACY_SQLITE_TRANSACTION_ASSUMPTION"} if protocol["code"] in {
                "CONNECTION_CLOSED", "TRANSACTION_ALREADY_ACTIVE", "TRANSACTION_NOT_ACTIVE"} else set())
            | ({"LOCAL_LOCK_NO_EXTERNAL_RELEASE_ASSUMPTION"} if protocol["code"] == "LOCAL_LOCK_REACQUIRE" else set()))
    concurrency = proof.get("concurrency_witness")
    if valid_concurrency_witness(concurrency, location.start_line, proof["line_count"]):
        result["concurrency_witness"] = {**concurrency, "file_path": location.file_path,
                                         "ref": finding_ref + ":source_proof",
                                         "kind": "BOUNDED_TWO_WORKER_SCHEDULE"}
        result["limitations"] = sorted(set(result["limitations"]) | {"CONDITIONAL_SCHEDULE_ONLY",
            "STANDARD_LIBRARY_BINDINGS_ASSUMPTION", "NO_INCIDENT_CAUSALITY"})
    if (result.get("status") == "UNKNOWN" and proof.get("workflow_rule") == WORKFLOW_RULE
            and detector_kind == "static_scanner" and source_tool == WORKFLOW_SOURCE
            and detector_id == rule_id == WORKFLOW_RULE and valid_workflow_path(location.file_path)):
        result.update(status="RECORDED_STATIC_WITNESS", cause_code=WORKFLOW_RULE,
                      root_cause="The attested workflow uses a literal external action reference instead of a full immutable commit SHA.",
                      recommendation="Review and pin the action to the intended immutable commit; verify the workflow in trusted tests.",
                      cause_evidence=[finding_ref + ":source_proof", evidence_ref])
        result["limitations"] = sorted((set(result["limitations"]) - {"NO_QUALIFIED_CAUSE_RULE"})
                                       | {"INDEPENDENT_WORKFLOW_STRUCTURE_CHECK", "NO_RUNTIME_PROOF"})
    rule = proof.get("replay_rule")
    if (result.get("status") == "UNKNOWN" and isinstance(rule, str) and rule in EXPLANATIONS
            and detector_kind == "static_scanner" and source_tool == SOURCE and rule == detector_id == rule_id):
        result.update(status="RECORDED_STATIC_WITNESS", cause_code=rule, root_cause=EXPLANATIONS[rule],
                      recommendation="Review the reproduced source condition and validate intended behavior in trusted tests.",
                      cause_evidence=[finding_ref + ":source_proof", evidence_ref])
        result["limitations"] = sorted((set(result["limitations"]) - {"NO_QUALIFIED_CAUSE_RULE"}) | {"SCAN_TIME_DETECTOR_REPLAY", "NO_RUNTIME_PROOF"})
