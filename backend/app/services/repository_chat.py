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
    match = FILE.search(question) or IDENTIFIER.search(question)
    anchor = quoted.group(1) if quoted and quoted.group(1) else match.group() if match else quoted.group(2) if quoted else ""
    if anchor.lower() in {"is", "was", "it", "this", "that", "them", "those", "the", "responsible", "failed", "failing"}:
        anchor = ""
    if re.search(r"\b(exploit(?:ation|ing| payload)?|bypass authentication|evade detection|weaponiz\w+)\b", question, re.I):
        return {"intent": "unknown", "anchor": "", "finding_id": ""}
    if CRITICAL_REVIEW.search(question) and not (explicit_finding or quoted or FILE.search(question)):
        return {"intent": "critical_review", "review_focus": "overview", "anchor": "", "finding_id": ""}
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

    config = get_settings()
    if not config.DEEPRESOLVE_PREVIEW_ENABLED or config.is_production:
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
