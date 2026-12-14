"""Deterministic question routing and evidence composition for repository chat."""

import re

from sqlalchemy import or_

from app.agent_runtime.deepresolve_authority import AuthorityUnavailable
from app.agent_runtime.deepresolve_source_index import retrieve_source_locations
from app.artifacts.registry import ArtifactRegistryError
from app.artifacts.store import ArtifactStoreError
from app.core.config import get_settings
from app.models.change_analysis import ChangeAnalysisModel, ChangeImpactModel
from app.models.finding import EvidenceModel, FindingModel
from app.models.patch import PatchModel
from app.security.redaction import redact_secrets
from app.services.deepresolve_service import inspect_finding


ROUTES = (
    ("remediation", r"\b(fix|repair|remediat\w+|patch|mitigat\w+)\b"),
    ("impact", r"\b(blast radius|what (could|would) break|impact|downstream)\b"),
    ("change", r"\b(chang(?:e[ds]?|ing)|diff|latest commit|pull request)\b"),
    ("chainbrain", r"\b(chainbrain|supply[- ]chain|package risk|dependency risk)\b"),
    ("dependency", r"\b(depend(?:s|ency|encies)?|callers?|call sites?|imports?|connections?)\b"),
    ("related", r"\b(related (?:problems|issues|findings)|other findings)\b"),
    ("finding", r"\b(root cause|fail\w*|error|reason\w*|findings?|witness|z3|solver|transaction|lock|concurren\w*|invariant|evidence|related problems)\b"),
    ("architecture", r"\b(architecture|stack|entry points?|structure|components|overview|how .*organized)\b"),
    ("source", r"\b(where|source|implementation|defined|responsible|file|explain|show)\b"),
)
FOLLOW_UP = re.compile(r"\b(it|that|this|those|same|your conclusion|related|why|evidence|what about|which file is responsible)\b", re.I)
IDENTIFIER = re.compile(r"\b[A-Za-z][\w]*(?:_[A-Za-z0-9]+)+\b|\b[A-Za-z][a-z\d]+[A-Z][A-Za-z\d]+\b")
FILE = re.compile(r"(?<![\w/])(?:[\w.-]+/)*[\w-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|sql|json|ya?ml|toml|md)\b", re.I)
QUOTED = re.compile(r"`([\w./:-]{1,160})`|\b(?:function|symbol|module|class|depends? on|defined in)\s+([A-Za-z_][\w.]{1,120})", re.I)
UUID = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
CRITICAL_REVIEW = re.compile(r"\bcritical\s+(?:application\s+|runtime\s+)?(?:errors?|failures?|bugs?|defects?|incidents?)\b", re.I)
CRITICAL_FOLLOWUPS = (
    ("continue", r"^\s*(?:continue|resume)(?: (?:the )?(?:investigation|analysis|remaining files))?[.!?]?\s*$"),
    ("cause", r"\b(why|root cause|conditions?)\b"),
    ("subject", r"\b(responsible|which function|which files?)\b"),
    ("impact", r"\b(affected|impact|blast radius|other modules)\b"),
    ("verification", r"\b(verif\w*|evidence|conclusion)\b"),
    ("repair", r"\b(fix\w*|repair\w*|correction|remediat\w*)\b"),
    ("alternatives", r"\b(competing|alternative|other explanations)\b"),
)


def route_question(question: str, previous: dict) -> dict:
    quoted = QUOTED.search(question)
    explicit_finding = UUID.search(question)
    path = FILE.search(question)
    match = path or IDENTIFIER.search(question)
    anchor = quoted.group(1) if quoted and quoted.group(1) else match.group() if match else quoted.group(2) if quoted else ""
    if anchor.lower() in {"is", "was", "it", "this", "that", "them", "those", "the", "responsible", "failed", "failing"}:
        anchor = ""
    if re.search(r"\b(exploit(?:ation|ing| payload)?|bypass authentication|evade detection|weaponiz\w+)\b", question, re.I):
        return {"intent": "unknown", "anchor": "", "finding_id": ""}
    if CRITICAL_REVIEW.search(question) and not explicit_finding:
        # A CamelCase project name is ordinary prose in a repository-wide request.
        explicit_anchor = path.group() if path else anchor if quoted else ""
        return {"intent": "critical_review", "review_focus": "overview", "anchor": explicit_anchor, "finding_id": ""}
    if previous.get("intent") == "critical_review" and not (anchor or explicit_finding):
        focus = next((name for name, pattern in CRITICAL_FOLLOWUPS if re.search(pattern, question, re.I)), None)
        if focus:
            return {**previous, "review_focus": focus}
    follow_up = bool(FOLLOW_UP.search(question))
    intent = next((name for name, pattern in ROUTES if re.search(pattern, question, re.I)), "unknown")
    evidence_follow_up = re.search(r"\b(evidence supports|supporting evidence|your conclusion)\b", question, re.I)
    if follow_up and (intent in {"unknown", "source"} or evidence_follow_up) and not anchor and not explicit_finding:
        intent = previous.get("intent", intent)
    if intent == "unknown" and anchor:
        intent = "source"
    return {"intent": intent, "anchor": anchor or (previous.get("anchor", "") if follow_up else ""),
            "finding_id": explicit_finding.group().lower() if explicit_finding else previous.get("finding_id", "") if follow_up and not anchor else ""}


def mapping(value):
    return value if isinstance(value, dict) else {}


def items(value, maximum):
    return value[:maximum] if isinstance(value, list) else []


def reference(path=None, start=None, end=None, *, ref=None, href=None, label=None, snippet=None):
    return {"path": redact_secrets(path[:512]) if isinstance(path, str) else None,
            "start": start if type(start) is int and start > 0 else None,
            "end": end if type(end) is int and type(start) is int and end >= start > 0 else None,
            "ref": redact_secrets(ref[:300]) if isinstance(ref, str) else None, "href": href,
            "label": label, "snippet": redact_secrets(snippet[:1200]) if snippet else None}


def answer(status, title, text, *, citations=(), details=()):
    return {"status": status, "title": title, "markdown": redact_secrets(text),
            "citations": list(citations)[:12], "details": list(details)[:10]}


def location(candidate, *, label="Navigation candidate", href=None, ref=None):
    return reference(candidate.get("file_path"), candidate.get("start_line"), candidate.get("end_line"),
                     ref=ref or candidate.get("chunk_ref"), href=href, label=label)


def index_answer(db, scan, user, anchor):
    if not anchor:
        return answer("UNKNOWN", "Which part of the repository?",
                      "Name a file or symbol, or ask about the architecture or recorded changes for this revision.")
    result = retrieve_source_locations(db, tenant=user, repository_url=scan.repository_url,
                                       revision=scan.commit_hash, scan_id=scan.id, anchor_texts=(anchor,))
    candidates = [location(row) for row in result["source_candidates"][:8]]
    return answer("NAVIGATION" if candidates else "UNKNOWN", "Related source locations" if candidates else "No supported source location found",
                  "The saved index matched these locations. They are starting points for inspection." if candidates else
                  "The bounded index found no matching location for this question in the selected snapshot.",
                  citations=candidates, details=result["source_index_limitations"])


def dependency_answer(db, scan, user, anchor):
    navigation = index_answer(db, scan, user, anchor)
    paths = [anchor] if FILE.fullmatch(anchor) else list(dict.fromkeys(item["path"] for item in navigation["citations"] if item["path"]))
    if not paths:
        return navigation
    result = retrieve_source_locations(db, tenant=user, repository_url=scan.repository_url, revision=scan.commit_hash,
                                       scan_id=scan.id, anchor_texts=(anchor,), dependency_paths=paths)
    edges = [location(row, label=row["relationship"]) for row in result["source_candidates"][:8]]
    return answer("RECORDED" if edges else "UNKNOWN", "Saved incoming relationships",
                  "These incoming edges are present in the selected index. Relationships beyond its coverage remain unknown." if edges else
                  "The selected index supplied no matching incoming edges. Inspect the related source locations for context.",
                  citations=edges or navigation["citations"], details=result["source_index_limitations"])


def find_subject(db, scan_id, context):
    query = db.query(FindingModel).filter(FindingModel.scan_id == scan_id,
                                         FindingModel.verification_verdict == "CONFIRMED")
    if context["finding_id"]:
        return query.filter(FindingModel.id == context["finding_id"]).first()
    if not context["anchor"]:
        return None
    anchor = context["anchor"]
    candidates = query.filter(or_(FindingModel.title.contains(anchor, autoescape=True),
        FindingModel.evidences.any(or_(EvidenceModel.file_path == anchor,
            EvidenceModel.code_snippet.contains(anchor, autoescape=True))))).order_by(FindingModel.id).limit(2).all()
    return candidates[0] if len(candidates) == 1 else None


def finding_answer(db, scan, user, context):
    finding = find_subject(db, scan.id, context)
    if finding is None:
        navigation = index_answer(db, scan, user, context["anchor"])
        return answer("UNKNOWN", "No confirmed cause is available",
                      "There is no uniquely matching confirmed finding for this question. Share a file, symbol, or finding ID to narrow the investigation.",
                      citations=navigation["citations"], details=navigation["details"])
    context["finding_id"] = finding.id
    inspector = "/deepresolve/evidence?findingId=" + finding.id
    rows = (db.query(EvidenceModel).filter(EvidenceModel.finding_id == finding.id)
            .order_by(EvidenceModel.id).limit(4).all())
    citations = [reference(row.file_path, row.start_line, row.end_line, ref="finding-evidence:" + row.id,
                           href=inspector, label="Saved finding evidence", snippet=row.code_snippet) for row in rows]
    if context["intent"] == "related":
        related = (db.query(FindingModel.id, FindingModel.title, EvidenceModel.file_path, EvidenceModel.start_line)
                   .join(EvidenceModel, EvidenceModel.finding_id == FindingModel.id)
                   .filter(FindingModel.scan_id == scan.id, FindingModel.verification_verdict == "CONFIRMED",
                           FindingModel.id != finding.id, EvidenceModel.file_path.in_({row.file_path for row in rows}))
                   .order_by(FindingModel.id, EvidenceModel.id).limit(6).all())
        return answer("RECORDED" if related else "UNKNOWN", "Findings in the same source files",
                      "The selected scan recorded these findings in the same files." if related else
                      "No other confirmed finding was recorded in those files in this snapshot.",
                      citations=[reference(path, line, href="/deepresolve/evidence?findingId=" + ident,
                                           label=redact_secrets(title)) for ident, title, path, line in related])
    if context["intent"] == "remediation":
        patch = (db.query(PatchModel).filter(PatchModel.scan_id == scan.id, PatchModel.finding_id == finding.id,
                  PatchModel.machine_verdict == "PASSED", PatchModel.status.in_(("VERIFIED", "APPROVED")))
                 .order_by(PatchModel.updated_at.desc()).first())
        if patch:
            plan = mapping(patch.fix_plan_snapshot)
            steps = [redact_secrets(item["description"][:300]) for item in items(plan.get("ordered_changes"), 4)
                     if isinstance(item, dict) and isinstance(item.get("description"), str)]
            return answer("RECORDED", "Recorded verified candidate", patch.explanation[:1200],
                          citations=[*citations, reference(ref="patch:" + patch.id,
                              href="/remediation?findingId=" + finding.id, label="Remediation workspace")],
                          details=["The saved machine verdict is PASSED. Deployment authority remains in the existing approval workflow.", *steps])
        return answer("UNKNOWN", "No saved verified fix", "The selected revision has no matching candidate that passed patch verification.",
                      citations=[*citations, reference(href="/remediation?findingId=" + finding.id, label="Remediation workspace")])

    from app.services.source_review import causal_investigation_allowed
    config = get_settings()
    if not causal_investigation_allowed(config):
        return answer("RECORDED", "Saved finding record", finding.description[:1400],
                      citations=[reference(href="/scans/" + scan.id, label="Open saved finding and scan")],
                      details=["DeepResolve proof replay is unavailable in this environment. The cause remains unknown in this answer."])
    try:
        proof = inspect_finding(db, finding=finding, scan=scan, tenant=user)
    except (AuthorityUnavailable, ArtifactRegistryError, ArtifactStoreError, OSError,
            ValueError, TypeError, KeyError, RecursionError):
        return answer("UNKNOWN", "Canonical proof unavailable", "The saved finding could not be bound to complete DeepResolve evidence for this revision.",
                      citations=[reference(href="/scans/" + scan.id, label="Open saved finding and scan")])

    details = list(proof["limitations"][:7])
    for group in ("candidates", "hybrid_candidates", "source_candidates"):
        for item in proof.get(group, [])[:2]:
            citations.append(location(item, href=inspector, ref=item.get("node_ref") or item.get("chunk_ref")))
    if context["intent"] == "dependency":
        for site in mapping(proof.get("cross_module_slice")).get("sites", [])[:4]:
            citations.append(reference(site["file_path"], site["line"], href=inspector, label="Cross-module slice site"))
        return answer("NAVIGATION", "Recorded dependency evidence", "These graph and slice locations are bounded by the saved finding and revision.",
                      citations=citations, details=details)

    verdict = "RECORDED" if proof["status"] != "UNKNOWN" else "UNKNOWN"
    summary = proof.get("root_cause") or "The evidence does not establish a supported cause for an actual failure."
    title = "Recorded static assessment" if verdict == "RECORDED" else "Cause unknown"
    for ref in proof.get("cause_evidence", [])[:4]:
        citations.insert(0, reference(ref=ref, href=inspector, label="Static assessment reference"))
    for name in ("conditional_failure", "concurrency_witness"):
        witness = mapping(proof.get(name))
        if not witness:
            continue
        solver = witness.get("candidate_solver")
        kind = str(witness.get("kind", "Bounded witness")).replace("_", " ").lower()
        details.insert(0, f"Conditional {kind}" + (f" · candidate solver {solver}" if solver else ""))
        if isinstance(witness.get("trace"), list):
            details.append(f"Recorded path contains {len(witness['trace'])} positions. Open the inspector for the path and scope assumptions.")
        citations.insert(0, reference(witness.get("file_path"), witness.get("line"), ref=witness.get("ref"),
                                      href=inspector, label="Conditional witness"))
        if verdict == "UNKNOWN":
            verdict = "CONDITIONAL"
            title = "Conditional witness available"
    return answer(verdict, title, summary, citations=citations, details=details)


def change_answer(db, scan, user, context):
    model = (db.query(ChangeAnalysisModel).filter_by(owner_user_id=user, repository_url=scan.repository_url,
                 head_commit_sha=scan.commit_hash, status="COMPLETED")
             .order_by(ChangeAnalysisModel.completed_at.desc(), ChangeAnalysisModel.id).first())
    if not model:
        return answer("UNKNOWN", "No matching change analysis", "Run PR Analysis for this revision to record an exact comparison. This chat is pinned to the selected commit.")
    href = "/changes/" + model.id
    if context["intent"] == "impact":
        query = db.query(ChangeImpactModel).filter_by(analysis_id=model.id)
        if anchor := context["anchor"]:
            query = query.filter(or_(ChangeImpactModel.source_file == anchor, ChangeImpactModel.affected_file == anchor,
                                     ChangeImpactModel.affected_symbol == anchor, ChangeImpactModel.source_symbol == anchor))
        impacts = query.order_by(ChangeImpactModel.id).limit(8).all()
        citations = []
        for impact in impacts:
            evidence = mapping(impact.evidence_payload)
            line_range = evidence.get("head_line_range")
            start, end = line_range if isinstance(line_range, list) and len(line_range) == 2 else (None, None)
            citations.append(reference(evidence.get("file_path") or impact.affected_file, start, end,
                ref="change-impact:" + impact.id, href=href, label=redact_secrets(f"{impact.verification_status} · {impact.title}")))
        return answer("RECORDED" if impacts else "UNKNOWN", "Recorded change impact", "These results describe the saved comparison. Behavior for hypothetical edits remains unknown.",
                      citations=citations or [reference(href=href, label="Open change analysis")])
    diff = mapping(mapping(model.model_metadata).get("diff_result"))
    if (diff.get("base_commit_sha"), diff.get("head_commit_sha"), diff.get("repository_url")) != (
        model.base_commit_sha, scan.commit_hash, scan.repository_url
    ):
        return answer("UNKNOWN", "Structural diff unavailable", "The saved comparison did not provide structural evidence for the selected revisions.",
                      citations=[reference(href=href, label="Open change analysis")])
    citations = []
    for file in map(mapping, items(diff.get("changed_files"), 8)):
        if not isinstance(file.get("file_path"), str):
            continue
        ranges = items(file.get("changed_line_ranges"), 1)
        start, end = ranges[0] if ranges and isinstance(ranges[0], list) and len(ranges[0]) == 2 else (None, None)
        citations.append(reference(file.get("file_path"), start, end, href=href, label=file.get("change_type")))
    return answer("RECORDED", "Saved commit comparison", f"Base `{model.base_commit_sha[:12]}` → selected commit `{scan.commit_hash[:12]}`.\n\n{model.changed_files_count} changed files and {model.changed_symbols_count} changed symbols were recorded.",
                  citations=citations or [reference(href=href, label="Open change analysis")])


def critical_review_answer(db, scan, user, context):
    """Review recorded correctness outcomes before attributing a critical failure."""
    metadata = mapping(scan.model_metadata)
    focus = context["review_focus"]
    confirmed = db.query(FindingModel).filter_by(scan_id=scan.id, verification_verdict="CONFIRMED")
    confirmed_total = confirmed.count()
    candidates = (confirmed.filter(FindingModel.severity == "CRITICAL",
                  FindingModel.source_tool.in_(("repolens-python-correctness", "route_contract")))
                  .order_by(FindingModel.id).limit(2).all())
    if len(candidates) == 1:
        context["finding_id"] = candidates[0].id
        intent = {"impact": "dependency", "repair": "remediation", "alternatives": "related"}.get(focus, "finding")
        return finding_answer(db, scan, user, {**context, "intent": intent})

    scan_link = "/scans/" + scan.id
    citations = [reference(ref=metadata.get("coverage_artifact_id"), href=scan_link, label="Saved scan coverage")]
    if metadata.get("analyzer_run_artifact_id"):
        citations.append(reference(ref=metadata["analyzer_run_artifact_id"], href=scan_link, label="Recorded analyzer run"))
    index = mapping(metadata.get("index_coverage"))
    scope = mapping(metadata.get("analysis_scope"))
    verification = mapping(metadata.get("verification_summary"))
    details = []
    if type(index.get("indexed_files")) is int and type(index.get("discovered_files")) is int:
        details.append(f"The index recorded {index['indexed_files']:,} of {index['discovered_files']:,} discovered files.")
    if type(scope.get("files_processed")) is int:
        details.append(f"The active analysis scope processed {scope['files_processed']:,} files.")
    excluded = verification.get("excluded_noncanonical_findings")
    if type(excluded) is int and excluded:
        details.append(f"The scan excluded {excluded:,} observations that lacked canonical confirmation.")
    unavailable = [str(item["tool"])[:80] for item in items(metadata.get("scanner_coverage"), 12)
                   if isinstance(item, dict) and item.get("status") in {"FAILED", "INVALID_OUTPUT", "UNAVAILABLE", "TIMEOUT"}
                   and isinstance(item.get("tool"), str)]
    if unavailable:
        details.append("Incomplete analyzer results · " + ", ".join(unavailable))

    if candidates:
        return answer("UNKNOWN", "Multiple critical correctness candidates", "The snapshot has more than one confirmed critical correctness finding. Name the observed behavior or an affected file so the review can distinguish them.",
                      citations=citations, details=details)
    verification_text = f"The revision has {confirmed_total:,} stored confirmed findings and zero confirmed critical application errors from the supported correctness detectors."
    if verification.get("canonical_confirmed_findings") == confirmed_total:
        verification_text += " The confirmed count agrees with the saved verification summary."
    elif type(verification.get("canonical_confirmed_findings")) is int:
        verification_text += " The saved verification summary reports a different confirmed count."
    outcomes = {
        "overview": ("No critical application error established", verification_text + " Coverage was bounded, so the scan cannot establish that the repository has no critical errors."),
        "cause": ("Cause and triggering conditions remain unknown", "The selected scan did not establish a critical application error to explain. No triggering condition was verified for this question."),
        "subject": ("No responsible function established", "The recorded evidence does not identify a function or source line responsible for a critical failure. A file or function can be explored separately as source navigation."),
        "impact": ("No affected modules established", "The graph contains recorded relationships, but the scan established no failure anchor from which to calculate an affected set."),
        "verification": ("Scan record cross-check", verification_text + " There is no eligible finding for DeepResolve to replay for this question."),
        "repair": ("No verified correction for this question", "There is no established failure to repair and no verified patch can be attributed to it. An observed symptom or specific file would give the next review a concrete subject."),
        "alternatives": ("No competing cause supported by this scan", "Incomplete coverage leaves possible failures outside the observed scope. The saved evidence does not support a specific competing cause."),
    }
    title, summary = outcomes[focus]
    return answer("UNKNOWN", title, summary, citations=citations, details=details)


def investigation_answer(report, focus):
    """Render persisted results without promoting witnesses into incidents."""
    supported = [hypothesis for hypothesis in report.hypotheses if hypothesis.state != "UNRESOLVED"]
    descriptions = [f"`{item.function or item.location.path}` at line {item.location.start}. {item.condition}"
                    for item in supported[:5]]
    details = [f"Verified {report.coverage.verified_files} source files at revision {report.revision[:12]}."]
    coverage = report.coverage
    if coverage.scope != "unknown":
        if coverage.previously_dispatched:
            details.append(f"This answer covers a new batch. Earlier turns dispatched {coverage.previously_dispatched} files.")
        if coverage.pending_files and coverage.scope == "repository":
            details.append(f"{coverage.pending_files} files remain in this inventory. Ask “Continue the investigation” for another bounded batch.")
        details.append(f"Sent {coverage.dispatched_files} of {coverage.eligible_files} eligible files "
                       f"in the inspected {coverage.scope} scope to bounded analysis. "
                       f"Unsupported source files: {coverage.unsupported_source_files}. "
                       f"Skipped Python path anchors: {coverage.skipped_path_anchors}. "
                       f"Candidate records omitted: {coverage.omitted_candidates}. "
                       f"Hypotheses omitted from the result list: {coverage.omitted_hypotheses}.")
    # The response has ten detail slots. Preserve limitations before routine events.
    if report.limitations:
        details.append("Analysis limits include " + ", ".join(dict.fromkeys(report.limitations)))
    details.extend(f"{engine.engine} · {engine.path or 'snapshot'} · {engine.status}"
                   for engine in report.engines[:12])
    citations = [reference(item.location.path, item.location.start, item.location.end, ref=item.location.blob,
                           label=item.state) for item in supported[:5]]
    for position, item in enumerate(supported[:5]):
        witness = item.witness or {}
        contract = witness.get("contract") or (witness.get("certificate") or {}).get("contract")
        if item.code == "PYTHON_DUPLICATE_BINDING" and contract and contract["start"] != item.location.start:
            citations.append(reference(item.location.path, contract["start"], contract["start"],
                                       ref=item.location.blob, label="First binding"))
        if item.state == "VERIFIED_STATIC_DEFECT" and isinstance(contract, dict) and contract.get("kind") == "LITERAL_DOCUMENTED_EXAMPLE":
            citations.append(reference(item.location.path, contract["start"], contract["end"],
                                       ref=item.location.blob, label="Documented output contract"))
        if (item.state == "VERIFIED_STATIC_DEFECT" and isinstance(contract, dict)
                and contract.get("kind") in {"UNBOUNDED_RECURSIVE_PATH", "ITERATOR_OVERWRITES_UPDATE",
                                             "INTEGER_REDUCTION_BOUNDARY"}):
            certificate = witness["certificate"]
            sites = {contract["example"]: "Source call" if contract.get("source_call") else "Documented example"}
            if contract["kind"] == "UNBOUNDED_RECURSIVE_PATH":
                sites.update((line, "Recursion guard") for line in certificate["guards"])
                if contract["documented_exception"]:
                    descriptions[position] += " The stack growth explains the documented exception."
            elif contract["kind"] == "ITERATOR_OVERWRITES_UPDATE":
                sites[certificate["loop"]] = "Iteration binding"
                if certificate["transformed"]:
                    descriptions[position] += " Replay varied one string from the source example."
            else:
                sites[contract["start"]] = "Integer operation"
                sites[contract["peer"]] = "Companion specification"
                if contract["corroboration"] != "REPLAYED":
                    descriptions[position] += (
                        " The companion formula gives zero for any defined integer quotient."
                        " Its imported helper was not executed."
                    )
            citations.extend(reference(item.location.path, line, ref=item.location.blob, label=label)
                             for line, label in sites.items())
        if item.state == "VERIFIED_STATIC_DEFECT" and isinstance(contract, dict) and contract.get("kind") == "DOCUMENTED_POLYNOMIAL_INTERPOLATION":
            citations.append(reference(item.location.path, contract["start"], contract["end"],
                                       ref=item.location.blob, label="Point schema and worked polynomial fits"))
            if focus in {"cause", "verification", "repair"}:
                control = witness["certificate"]["nonzero_control"]
                descriptions[position] += (
                    f" The original input reaches {control[0]} / {control[1]} at the same operation."
                    f" The product of the translated x differences is {contract['difference_product']},"
                    " so the points still determine a unique polynomial."
                )
        if item.state == "VERIFIED_STATIC_DEFECT" and isinstance(contract, dict) and contract.get("kind") == "DOCUMENTED_RANGE_REDUCTION":
            certificate = witness["certificate"]
            reads = certificate.get("reads", [])
            if focus in {"cause", "subject", "verification", "repair"}:
                match = certificate.get("influential_read")
                if match:
                    descriptions[position] += (
                        f" At line {match['read']}, the query read {match['value']} from index {match['index']}."
                        f" The last write to that cell was at line {match['write']}."
                        " Replacing just that read in a fresh replay restored the expected result."
                    )
                if focus == "repair":
                    descriptions[position] += (
                        " Check that each update preserves the documented reduction over stored values."
                        " Compare full and partial subranges with a plain array after each update,"
                        " including when a value decreases."
                    )
                if focus == "verification":
                    descriptions[position] += (
                        f" The source replay used {len(certificate['calls'])} public calls and"
                        f" {certificate['steps']} interpreter steps on a fresh instance."
                    )
            sites = {contract["constructor"]: "Constructor", contract["setter"]: "Point update contract",
                     contract["start"]: "Range contract"}
            for edge in reads:
                sites.setdefault(edge["write"], "Last write to a queried cell")
                sites.setdefault(edge["read"], "Read during the query")
            citations.extend(reference(item.location.path, line, ref=item.location.blob, label=label)
                             for line, label in list(sites.items())[:7])
    if focus == "impact":
        title = "Recorded dependencies"
        text = ("These recorded edges identify places to review for impact. Runtime impact remains unverified."
                if report.dependencies else "The bounded investigation established no incoming dependency evidence.")
        citations.extend(reference(edge.path, edge.line, label=edge.relationship) for edge in report.dependencies)
        if report.dependency_slices:
            text += " The Python dependency slices identify source expressions that contribute to candidate paths."
            sources = {item.path: item for item in report.evidence}
            sites = dict.fromkeys((site["file_path"], site["line"])
                                 for item in report.dependency_slices for site in item.certificate["sites"]
                                 if site["file_path"] != item.path and site["file_path"] in sources)
            citations.extend(reference(path, line, ref=sources[path].blob, label="Static value dependency")
                             for path, line in list(sites)[:8])
    elif focus == "repair":
        title = "Correction and validation"
        text = ("No correction has been independently verified. A regression test should exercise the recorded failing condition and a safe path."
                if supported else "No correction can be attributed to the current investigation results.")
    elif focus == "alternatives":
        title = "Competing explanations"
        unresolved = [item for item in report.hypotheses if item.state == "UNRESOLVED"]
        count = max(len(unresolved), report.coverage.unresolved_candidates)
        text = (f"{count} source candidates remain unresolved. The bounded analysis did not establish a failure for them." if count else
                "The covered source yielded no unresolved competing hypothesis." if report.evidence else
                "No authoritative source was available to evaluate competing explanations.")
        details.extend(f"{item.location.path}:{item.location.start} · {item.condition}" for item in unresolved[:5])
    else:
        title = {"cause": "Failure conditions", "subject": "Responsible source locations",
                 "verification": "Source and reasoning verification"}.get(focus, "Causal investigation")
        text = ("The investigation examined verified source and did not establish a supported failure condition in its bounded scope."
                if report.evidence else "The investigation could not obtain authoritative source for this snapshot.")
    if descriptions:
        text = (text + "\n\n" if focus in {"repair", "alternatives", "impact"} else "") + "\n\n".join(descriptions)
        text += "\n\nApplication reachability, incident occurrence, and critical severity remain unverified."
    if report.disprovals:
        checks = {"ZERO_DIVISOR": "A zero divisor", "MISSING_MAPPING_KEY": "A missing dictionary key",
                  "INDEX_OUT_OF_RANGE": "An out-of-range index"}
        for proof in report.disprovals[:5]:
            location = proof.location
            failure = checks.get(proof.code, "The checked failure")
            text += f"\n\n{failure} is ruled out at `{location.path}:{location.start}`. {proof.assumption}"
            citations.append(reference(location.path, location.start, ref=location.blob, label="Guard proof"))
            citations.extend(reference(site.path, site.start, ref=site.blob, label="Guard or value definition")
                             for site in proof.dependencies if (site.path, site.start) != (location.path, location.start))
    return answer(report.status, title, text, citations=citations, details=details)


def compose_answer(db, scan, user, context):
    intent = context["intent"]
    if intent == "critical_review":
        return critical_review_answer(db, scan, user, context)
    if intent in {"finding", "remediation", "related"} or (intent in {"source", "dependency"} and context["finding_id"]):
        return finding_answer(db, scan, user, context)
    if intent in {"change", "impact"}:
        return change_answer(db, scan, user, context)
    metadata = mapping(scan.model_metadata)
    if intent == "architecture":
        graph = mapping(metadata.get("graph_coverage"))
        counts = [f"{graph[key]} {label}" for key, label in (("total_nodes", "nodes"), ("total_edges", "relationships")) if type(graph.get(key)) is int]
        source = index_answer(db, scan, user, context["anchor"] or "router main entrypoint")
        return answer("RECORDED" if counts else "UNKNOWN", "Repository architecture",
                      "The saved scan recorded " + " and ".join(counts) + "." if counts else "The selected snapshot has no recorded architecture counts.",
                      citations=[*source["citations"], reference(href="/scans/" + scan.id, label="Open saved scan")],
                      details=["Graph coverage complete" if graph.get("complete") is True else "Graph coverage is incomplete or unreported.", *source["details"]])
    if intent == "chainbrain":
        report = mapping(metadata.get("supply_chain"))
        citations = [reference(item.get("file_path"), item.get("line_number"), ref=item.get("rule_id"),
                               href="/scans/" + scan.id, label=redact_secrets(str(item.get("title", "Recorded signal"))))
                     for item in items(report.get("signals"), 8) if isinstance(item, dict) and isinstance(item.get("file_path"), str)]
        return answer("HYPOTHESIS" if citations else "UNKNOWN", "Saved ChainBrain assessment",
                      "ChainBrain records heuristic supply-chain signals for review. These signals cannot establish compromise." if citations else
                      "This scan provides no matching ChainBrain signals to explain.", citations=citations)
    if intent == "dependency":
        return dependency_answer(db, scan, user, context["anchor"])
    if intent == "source":
        return index_answer(db, scan, user, context["anchor"])
    return answer("UNKNOWN", "This question has no supported reasoning path",
                  "Ask about a source file or symbol, repository architecture, recorded changes, a finding, or verified remediation for the selected snapshot.")
