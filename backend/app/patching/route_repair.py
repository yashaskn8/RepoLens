"""Bounded cross-language route correction; no inference or runtime execution."""
import difflib
import hashlib
import re

from app.graph.builder import build_repository_graph
from app.graph.schemas import ContractMatchStatus
from app.patching.schemas import PatchProposal
from app.schemas.enums import VerificationVerdict


def supports_route_plan(finding):
    if (finding.verification_verdict != VerificationVerdict.CONFIRMED
            or finding.source_tool != "route_contract" or finding.detector_kind != "contract_matcher"
            or not finding.evidences or len(finding.evidences) != 1):
        return False
    ev = finding.evidences[0]
    return bool(ev.start_line and ev.start_line == ev.end_line
        and re.fullmatch(r"[A-Za-z0-9_./-]+[.](?:ts|tsx|js|jsx)", ev.file_path)
        and re.fullmatch(r"route_contract:" + re.escape(ev.file_path) + r":(?:GET|HEAD):/[A-Za-z0-9_/-]+", finding.detector_id or ""))


def route_match(finding, manifest):
    if not supports_route_plan(finding) or manifest is None or manifest.analysis_scope is None or manifest.analysis_scope.truncated:
        return None
    ev = finding.evidences[0]
    _, method, url = finding.detector_id.rsplit(":", 2)
    report = build_repository_graph(manifest).evaluate_route_contracts()
    matches = [m for m in report.matches if m.frontend_file == ev.file_path
               and m.frontend_line == ev.start_line and m.frontend_method == method and m.frontend_url == url]
    if len(matches) != 1:
        return None
    m = matches[0]
    if (m.status != ContractMatchStatus.METHOD_MISMATCH
            or len(m.matched_route_ids) != 1 or m.matched_backend_paths != [url]
            or len(m.matched_backend_methods) != 1
            or m.matched_backend_methods[0] not in {"GET", "HEAD"}
            or m.matched_backend_methods[0] == method
            or not m.backend_file or not m.backend_file.endswith(".py")):
        return None
    return m


def build_route_patch(finding, plan, sources, manifest):
    from app.patching.validator import validate_patch_proposal
    def unavailable():
        raise ValueError("No supported deterministic rewrite for this exact source.")

    match = route_match(finding, manifest)
    if match is None or plan.finding_id != finding.id:
        unavailable()
    path = finding.evidences[0].file_path
    if set(sources) != {path} or plan.files_expected_to_change != [path]:
        unavailable()
    source = sources[path]
    entry = next((f for f in manifest.files if f.path == path), None)
    data = source.encode("utf-8")
    if (not entry or entry.is_binary or entry.skipped_reason is not None
            or entry.size_bytes != len(data) or entry.content_sha256 != hashlib.sha256(data).hexdigest()
            or "\r" in source or "\x00" in source or not source.endswith("\n")):
        unavailable()
    if len(re.findall(r"\bfetch\b", source)) != 1 or re.search(r"\b(?:const|let|var|function|class)\s+fetch\b|\bfetch\s*=|\bimport\b[^\n]*\bfetch\b", source):
        unavailable()
    lines = source.splitlines(keepends=True)
    index = finding.evidences[0].start_line - 1
    if index >= len(lines):
        unavailable()
    # Only exact one-line global fetch literal with a method-only options
    # object. No request body, credentials, dynamic URL, alias or write method.
    pattern = (r"(?P<prefix> +(?:return |await )?fetch\(['\"]"
               + re.escape(match.frontend_url)
               + r"['\"], *\{ *method: *['\"])(?P<method>"
               + re.escape(match.frontend_method)
               + r")(?P<suffix>['\"] *\} *\);\n)")
    statement = re.fullmatch(pattern, lines[index])
    if statement is None:
        unavailable()
    changed = list(lines)
    changed[index] = statement["prefix"] + match.matched_backend_methods[0] + statement["suffix"]
    diff = "".join(difflib.unified_diff(lines, changed, fromfile="a/"+path, tofile="b/"+path))
    proposal = PatchProposal(finding_id=finding.id, plan_id=plan.id, unified_diff=diff,
        files_modified=[path], explanation="Align the literal client read method with the uniquely recorded Python route.",
        expected_behavior_change="GET and HEAD differ in response-body behavior; verify caller intent, authorization and response handling.",
        generated_tests_or_test_plan=plan.validation_plan)
    proposal.validation_report = validate_patch_proposal(proposal, plan, manifest=manifest, repo_files={path})
    if not proposal.validation_report.is_valid:
        unavailable()
    return proposal
