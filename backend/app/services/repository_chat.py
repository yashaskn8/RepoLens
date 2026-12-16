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
    ("unsupported_scope", r"\b(generate|write|rewrite|edit|modify|apply)\s+(?:a\s+|the\s+|me\s+)?(?:replacement\s+|fixed\s+|patched\s+|complete\s+)?(?:code|implementation|patch|pr|pull request)\b|\b(production\s+(?:traffic|latency|uptime|revenue|users?)|how many users|sla\s+breach|live\s+server\s+logs?)\b"),
    ("coverage", r"\b(not\s+(?:yet\s+)?analy[sz]ed|unanaly[sz]ed|not\s+(?:yet\s+)?(?:inspected|covered|checked|examined)|blind\s*spots?|what\s+(?:critical\s+)?areas?.*not|skipped\s+files?|remaining\s+files?|outside\s+(?:the\s+)?scope)\b"),
    ("falsification", r"\b(prove\s+(?:your\s+)?(?:current\s+)?(?:explanation|conclusion|hypothesis|claim)\s+wrong|falsif\w+|refut\w+|disprov\w+|overturn|what\s+would\s+(?:change|invalidate)\s+your)\b"),
    ("guard_critique", r"\b(defensive\s+guard|local\s+(?:guard|check)|null\s+check|why\s+would\s+adding\s+a\s+.*guard\s+fail|band[- ]?aid|only\s+(?:mask|suppress|hide))\b"),
    ("state_origin", r"\b(state\s+transition|first\s+(?:becomes?|turns?|goes?)\s+(?:inconsistent|corrupt\w*|invalid|stale|diverg\w*)|where\s+does\s+(?:the\s+)?state\s+first)\b"),
    ("intent_check", r"\b(actually\s+a\s+(?:defect|bug|error)|intentional\s+behavior|by\s+design|intended\s+behavior|false\s+positive|or\s+(?:an?\s+)?intentional)\b"),
    ("assumptions", r"\b(which\s+assumption|hidden\s+assumption|implicit\s+(?:assumption|contract)|both\s+functions?\s+appear\s+correct|individually\s+correct|appear\s+correct)\b"),
    ("certainty", r"\b(are\s+you\s+certain|how\s+certain|how\s+confident|relying\s+on\s+incomplete\s+evidence|incomplete\s+evidence|certain\s+about\s+this)\b"),
    ("alternatives", r"\b(competing|alternative|other\s+explanations?|another\s+component\s+produce\s+the\s+same\s+symptom|same\s+symptom|what\s+else\s+could\s+(?:cause|produce|trigger))\b"),
    ("upstream", r"\b(upstream|hiding|mask\w*|apparent\s+failure|symptom)\b"),
    ("conditions", r"\b(under\s+(?:exactly\s+)?what\s+conditions?|exact\s+conditions?|trigger\w*\s+conditions?|when\s+does\s+.*\s+occur)\b"),
    ("repair", r"\b(correction\s+scope|fix\w*|repair\w*|correction|remediat\w*)\b"),
    ("verification", r"\b(verif\w*|evidence|conclusion|uncertain\w*)\b"),
    ("cause", r"\b(why|root\s+cause|conditions?)\b"),
    ("subject", r"\b(responsible|which\s+function|which\s+files?|contribute|dependencies)\b"),
    ("impact", r"\b(affected|impact|blast\s+radius|other\s+modules)\b"),
)


def interpret_critical_followup_facets(question: str) -> str | None:
    """Multi-axis deterministic semantic interpreter for analytical follow-up questions.

    Evaluates orthogonal semantic axes (coverage, falsification, guard critique, state origin,
    intent vs defect, implicit assumptions, epistemic certainty, alternatives, upstream blame,
    triggering conditions, minimal remediation scope, evidence verification, and non-agentic
    scope refusals) without relying on brittle exact-string question matching.
    """
    return next((name for name, pattern in CRITICAL_FOLLOWUPS if re.search(pattern, question, re.I)), None)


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
    if previous.get("intent") == "critical_review":
        focus = interpret_critical_followup_facets(question)
        if focus == "unsupported_scope":
            return {**previous, "review_focus": "unsupported_scope"}
        # Compositional analytical queries inside an active investigation (single canonical parser in chat_reasoner).
        from app.services.chat_reasoner import should_route_to_reasoner
        if previous.get("investigation_job_id") and should_route_to_reasoner(question):
            return {**previous, "review_focus": "reasoned"}
        if focus and not (anchor or explicit_finding):
            return {**previous, "review_focus": focus}
        # Preserve analytical follow-up context when an active investigation exists and the user
        # probes a causal/epistemic facet while naming a specific file/symbol from the repo.
        if focus in {"coverage", "falsification", "guard_critique", "state_origin", "intent_check", "assumptions", "certainty", "alternatives"} and previous.get("investigation_job_id"):
            return {**previous, "review_focus": focus}
        if previous.get("investigation_job_id") and (path or anchor) and not explicit_finding and not re.search(r"\b(chang(?:e[ds]?|ing)|diff|chainbrain|architecture)\b", question, re.I):
            return {**previous, "review_focus": "reasoned"}
    follow_up = bool(FOLLOW_UP.search(question))
    intent = next((name for name, pattern in ROUTES if re.search(pattern, question, re.I)), "unknown")
    # Route analytical causal/epistemic questions directly to the deterministic chat reasoner
    # over persisted scan-level causal intelligence even on Turn 1 (without requiring a prior
    # "critical errors" prompt).
    if not explicit_finding and intent not in {"change", "chainbrain"}:
        from app.services.chat_reasoner import should_route_to_reasoner
        if should_route_to_reasoner(question):
            return {
                "intent": "scan_reasoned",
                "anchor": anchor or (previous.get("anchor", "") if follow_up else ""),
                "finding_id": "",
                "question": question,
            }
    evidence_follow_up = re.search(r"\b(evidence supports|supporting evidence|your conclusion)\b", question, re.I)
    if follow_up and (intent in {"unknown", "source"} or evidence_follow_up) and not anchor and not explicit_finding:
        intent = previous.get("intent", intent)
    if intent == "unknown" and anchor:
        intent = "source"
    out = {
        "intent": intent,
        "anchor": anchor or (previous.get("anchor", "") if follow_up else ""),
        "finding_id": explicit_finding.group().lower() if explicit_finding else previous.get("finding_id", "") if follow_up and not anchor else "",
    }
    if intent == "critical_review":
        out["review_focus"] = (
            previous.get("review_focus", "overview")
            if follow_up and previous.get("intent") == "critical_review"
            else "overview"
        )
    return out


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
    focus = context.get("review_focus", "overview")
    confirmed = db.query(FindingModel).filter_by(scan_id=scan.id, verification_verdict="CONFIRMED")
    confirmed_total = confirmed.count()
    candidates = (confirmed.filter(FindingModel.severity.in_(("CRITICAL", "HIGH")),
                  FindingModel.source_tool.in_(("repolens-python-correctness", "route_contract", "repolens-core", "repolens-workflow-security")))
                  .order_by(FindingModel.id).limit(4).all())
    # Prefer CRITICAL candidates over HIGH when multiple exist
    crit_candidates = [c for c in candidates if c.severity == "CRITICAL"]
    if crit_candidates:
        candidates = crit_candidates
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

    # Surface verified scan-level causal intelligence (compositional root causes, cross-language contracts,
    # domain contracts, invariant defects, and interprocedural semantic security flows) directly in chat!
    ci = mapping(metadata.get("causal_intelligence"))
    ci_conclusions = items(ci.get("admitted_conclusions"), 8)
    ci_flows = items(ci.get("semantic_flows"), 6)
    ci_proofs = items(ci.get("verified_contract_proofs"), 6)
    if ci:
        eng_map = mapping(ci.get("engines_executed"))
        if eng_map:
            details.append("Scan causal intelligence engines · " + ", ".join(f"{k}={v}" for k, v in sorted(eng_map.items())))
        if ci_conclusions or ci_proofs or ci_flows:
            for item in ci_proofs[:3]:
                if isinstance(item, dict) and item.get("path"):
                    citations.append(reference(item["path"], item.get("line"), href=scan_link, label=f"PROOF · {item.get('code')}"))
            for item in ci_conclusions[:4]:
                if isinstance(item, dict) and item.get("path"):
                    citations.append(reference(item["path"], item.get("line"), href=scan_link, label=f"{item.get('evidence_class', 'CONDITIONAL')} · {item.get('code')}"))
            for fl in ci_flows[:2]:
                if isinstance(fl, dict) and fl.get("sink_file"):
                    citations.append(reference(fl["sink_file"], fl.get("sink_line"), href=scan_link, label=f"FLOW · {fl.get('source_kind')}→{fl.get('sink_kind')}"))

    if candidates:
        return answer("UNKNOWN", "Multiple critical correctness candidates", "The snapshot has more than one confirmed critical correctness finding. Name the observed behavior or an affected file so the review can distinguish them.",
                      citations=citations, details=details)
    if (ci_conclusions or ci_proofs or ci_flows) and focus in {"overview", "cause", "conditions", "upstream", "subject", "verification", "certainty"}:
        ci_lines = [
            f"Recorded scan-level deterministic causal intelligence (`{scan.commit_hash[:12]}`): "
            f"**{len(ci_proofs)}** verified contract proof(s), **{len(ci_conclusions)}** admitted conditional causal conclusion(s), "
            f"**{len(ci_flows)}** interprocedural semantic security flow(s), and **{confirmed_total}** confirmed scan finding(s)."
        ]
        for p in ci_proofs[:3]:
            if isinstance(p, dict):
                ci_lines.append(f"- [PROOF] `{p.get('path')}:{p.get('line')}` (`{p.get('code')}`): {p.get('condition', '')[:220]}")
        for c in ci_conclusions[:5]:
            if isinstance(c, dict):
                rc_note = f" (root cause `{c.get('root_cause_path')}:{c.get('root_cause_line')}`)" if c.get("root_cause_path") else ""
                ci_lines.append(f"- [{c.get('evidence_class', 'CONDITIONAL')}] `{c.get('path')}:{c.get('line')}` (`{c.get('code')}`){rc_note}: {c.get('symptom', '')[:220]}")
        for fl in ci_flows[:3]:
            if isinstance(fl, dict):
                ci_lines.append(f"- [SEMANTIC_FLOW] `{fl.get('source_file')}:{fl.get('source_line')}` ({fl.get('source_kind')}) → `{fl.get('sink_file')}:{fl.get('sink_line')}` ({fl.get('sink_kind')}) [sanitized={fl.get('sanitized')}]")
        ci_lines.append("Bounded static/operational scope: runtime impact remains unverified.")
        return answer("RECORDED" if ci_proofs else "CONDITIONAL", "Recorded scan-level causal intelligence", "\n".join(ci_lines),
                      citations=citations, details=details)
    verification_text = f"The revision has {confirmed_total:,} stored confirmed findings and zero confirmed critical application errors from the supported correctness detectors."
    if verification.get("canonical_confirmed_findings") == confirmed_total:
        verification_text += " The confirmed count agrees with the saved verification summary."
    elif type(verification.get("canonical_confirmed_findings")) is int:
        verification_text += " The saved verification summary reports a different confirmed count."
    outcomes = {
        "overview": ("No critical application error established", verification_text + " Coverage was bounded, so the scan cannot establish that the repository has no critical errors."),
        "cause": ("Cause and triggering conditions remain unknown", "The selected scan did not establish a critical application error to explain. No triggering condition was verified for this question."),
        "conditions": ("Triggering conditions remain unknown", "No established critical defect exists in this scan from which to derive triggering conditions."),
        "upstream": ("No upstream defect chain established", "The selected scan did not establish an apparent failure site or upstream producer-consumer defect chain."),
        "subject": ("No responsible function established", "The recorded evidence does not identify a function or source line responsible for a critical failure. A file or function can be explored separately as source navigation."),
        "impact": ("No affected modules established", "The graph contains recorded relationships, but the scan established no failure anchor from which to calculate an affected set."),
        "verification": ("Scan record cross-check", verification_text + " There is no eligible finding for DeepResolve to replay for this question."),
        "repair": ("No verified correction for this question", "There is no established failure to repair and no verified patch can be attributed to it. An observed symptom or specific file would give the next review a concrete subject."),
        "alternatives": ("No competing cause supported by this scan", "Incomplete coverage leaves possible failures outside the observed scope. The saved evidence does not support a specific competing cause."),
        "coverage": ("Unanalyzed scope and coverage limits", verification_text + " Bounded scan coverage leaves unindexed or unsupported files outside analytical verification."),
        "falsification": ("Falsification criteria unavailable", "No causal hypothesis was established by this scan to falsify."),
        "guard_critique": ("No failure site established for guard critique", "No upstream-vs-downstream defect chain was established by this scan."),
        "state_origin": ("No inconsistent state transition established", "No state-transition defect was established in this bounded scan."),
        "intent_check": ("Defect vs intentional behavior remains unknown", "No established finding exists to evaluate against contractual requirements."),
        "assumptions": ("No broken interaction assumption established", "No cross-component contract mismatch was established in this scan."),
        "certainty": ("Epistemic status: incomplete evidence", verification_text + " Coverage was bounded, so absence of a finding does not prove absence of defects."),
        "unsupported_scope": ("Outside non-agentic static analytical scope", "RepoLens is strictly a non-agentic, LLM-independent analytical instrument: it does not generate replacement code, modify source files, or report live production runtime telemetry."),
    }
    title, summary = outcomes.get(focus, outcomes["overview"])
    return answer("UNKNOWN", title, summary, citations=citations, details=details)


def _format_causal_focus(item, focus: str, *, report=None) -> tuple[str, list[dict]]:
    """Render structured compositional CausalExplanation & MinimalRemediation fields for a specific focus."""
    witness = item.witness if isinstance(item.witness, dict) else {}
    causal = witness.get("causal_explanation") if isinstance(witness.get("causal_explanation"), dict) else None
    remediation = witness.get("minimal_remediation") if isinstance(witness.get("minimal_remediation"), dict) else None
    if remediation is None:
        from app.services.minimal_remediation import build_minimal_remediation
        remediation = build_minimal_remediation(
            code=item.code, state=item.state, path=item.location.path,
            line=item.location.start, function=item.function,
            condition=item.condition, dependency_lines=item.dependency_lines,
            witness=witness,
        ).to_dict()

    extra_citations: list[dict] = []
    if causal:
        rc = mapping(causal.get("root_cause"))
        fl = mapping(causal.get("failure_location"))
        if rc.get("path") and rc.get("line"):
            extra_citations.append(reference(
                rc["path"], rc["line"], label=f"Root cause ({rc.get('blame') or rc.get('causality_class') or 'origin'})"
            ))
        for step in items(causal.get("propagation_chain"), 6):
            if isinstance(step, dict) and step.get("path") and step.get("line"):
                extra_citations.append(reference(
                    step["path"], step["line"], label=f"{step.get('role', 'STEP')} · {step.get('fact', '')}"[:120]
                ))

    if focus == "cause":
        if causal:
            rc = mapping(causal.get("root_cause"))
            cf = mapping(rc.get("counterfactual"))
            op = f" (`{rc['operation']}`)" if rc.get("operation") else ""
            parts = [
                f"**Primary defect (`{item.code}`)**: {causal.get('observable_symptom') or item.condition}",
                f"**Root cause origin**: `{rc.get('path')}:{rc.get('function') or 'module'}` line {rc.get('line')}{op}.",
                f"**Violated invariant**: {causal.get('violated_invariant')}",
                f"**Causality classification**: `{rc.get('causality_class', 'UNVERIFIED')}` (blame attribution: `{rc.get('blame', 'UNKNOWN')}`, contract authority: `{causal.get('contract_authority', 'INFERRED_EXPECTATION')}`).",
            ]
            if cf:
                parts.append(
                    f"**Counterfactual check ({cf.get('method')})**: {cf.get('intervention')} → "
                    f"baseline_failed={cf.get('baseline_failed')}, intervened_failed={cf.get('intervened_failed')}, "
                    f"necessary={cf.get('necessary')}, sufficient={cf.get('sufficient')}."
                )
            return "\n\n".join(parts), extra_citations
        return f"**Primary defect (`{item.code}`)** at `{item.location.path}:{item.location.start}` (`{item.function or 'module'}`): {remediation['why']}", extra_citations

    if focus == "subject":
        lines = [f"**Primary failure site**: `{item.location.path}:{item.location.start}` in `{item.function or 'module'}` (`{item.code}`). {item.condition}"]
        if causal:
            rc = mapping(causal.get("root_cause"))
            lines.append(f"**Root-cause origin**: `{rc.get('path')}:{rc.get('line')}` in `{rc.get('function') or 'module'}`.")
            chain = items(causal.get("propagation_chain"), 8)
            if chain:
                lines.append("**Propagation chain**:\n" + "\n".join(
                    f"- [{s.get('role')}] `{s.get('path')}:{s.get('line')}` (`{s.get('function')}`): {s.get('fact', '')}"
                    for s in chain if isinstance(s, dict)
                ))
        elif item.dependency_lines:
            lines.append(f"**Contributing source lines in `{item.location.path}`**: {', '.join(str(ln) for ln in item.dependency_lines[:12])}.")
        if report and report.dependencies:
            lines.append("**Recorded incoming graph dependencies**:\n" + "\n".join(
                f"- `{dep.path}:{dep.line}` ({dep.relationship})" for dep in report.dependencies[:8]
            ))
        return "\n\n".join(lines), extra_citations

    if focus == "conditions":
        lines = [f"**Triggering conditions for `{item.code}`** at `{item.location.path}:{item.location.start}`:"]
        lines.append(remediation["when"])
        if causal:
            trig = mapping(causal.get("triggering_condition"))
            if trig:
                kv = ", ".join(f"`{k}={v!r}`" for k, v in list(trig.items())[:8])
                lines.append(f"**Recorded witness parameters**: {kv}.")
            factors = items(causal.get("contributing_factors"), 6)
            if factors:
                lines.append("**Required co-occurring factors**:\n" + "\n".join(f"- {f}" for f in factors))
        elif isinstance(witness, dict) and witness.get("inputs") is not None:
            lines.append(f"**Modeled inputs**: `{witness['inputs']!r}`.")
        return "\n\n".join(lines), extra_citations

    if focus == "upstream":
        if causal:
            rc = mapping(causal.get("root_cause"))
            fl = mapping(causal.get("failure_location"))
            distinct = bool(rc.get("distinct_from_failure_site"))
            header = (
                f"**Yes — the apparent failure site (`{fl.get('path')}:{fl.get('line')}`) is downstream of an upstream origin (`{rc.get('path')}:{rc.get('line')}` in `{rc.get('function')}`).**"
                if distinct else
                f"**Failure and primary origin coincide at `{fl.get('path')}:{fl.get('line')}`** (blame attribution: `{rc.get('blame')}`)."
            )
            comps = items(causal.get("competing_explanations"), 4)
            comp_lines = []
            for c in comps:
                if not isinstance(c, dict):
                    continue
                loc = mapping(c.get("location"))
                mask_note = " — **WARNING: a local defensive guard here would mask the upstream defect**" if c.get("masks_upstream_defect") else ""
                comp_lines.append(
                    f"- **{c.get('hypothesis_id')}** (`{loc.get('path')}:{loc.get('line')}`, `{c.get('causality_class')}`, authority=`{c.get('authority')}`): "
                    f"{c.get('claim')}{mask_note}"
                )
            parts = [header]
            if comp_lines:
                parts.append("**Competing causal hypotheses (counterfactually evaluated)**:\n" + "\n".join(comp_lines))
            unc = items(causal.get("uncertainty_resolution_plan"), 4)
            if unc:
                parts.append("**Evidence needed to resolve boundary ownership**:\n" + "\n".join(f"- {u}" for u in unc))
            return "\n\n".join(parts), extra_citations
        dep_note = (
            f"Recorded upstream dependency lines in `{item.location.path}`: {', '.join(str(ln) for ln in item.dependency_lines[:10])}."
            if item.dependency_lines else
            "No distinct cross-file upstream producer was established within the bounded snapshot; inspect callers to check whether invalid values enter from upstream."
        )
        return f"**Failure site**: `{item.location.path}:{item.location.start}` (`{item.code}`). {dep_note}", extra_citations

    if focus == "repair":
        what = mapping(remediation.get("what"))
        where = mapping(remediation.get("where"))
        lines = [
            f"**Minimal correction scope (`{remediation['status']}`, no replacement code generated)**:",
            f"- **WHY**: {remediation['why']}",
            f"- **WHERE**: `{where.get('file_path')}` · `{where.get('function') or 'module'}` · fault line {where.get('fault_line')} · minimal causal slice lines {where.get('causal_slice_lines')}",
            f"- **WHEN**: {remediation['when']}",
            f"- **WHAT must change ({what.get('scope_kind')})**: {what.get('guidance')}",
        ]
        if what.get("invariant_to_restore"):
            lines.append(f"- **Invariant to restore**: {what['invariant_to_restore']}")
        verify_steps = items(remediation.get("how_to_verify"), 5)
        if verify_steps:
            lines.append("**HOW to independently verify**:\n" + "\n".join(f"- {step}" for step in verify_steps))
        unc = items(remediation.get("uncertainty_reasons"), 4)
        if unc:
            lines.append("**Remaining remediation uncertainty**:\n" + "\n".join(f"- {u}" for u in unc))
        return "\n\n".join(lines), extra_citations

    if focus == "verification":
        parts = [f"**Evidence status for `{item.code}` at `{item.location.path}:{item.location.start}`**: `{item.state}`."]
        if causal:
            rc = mapping(causal.get("root_cause"))
            cf = mapping(rc.get("counterfactual"))
            parts.append(
                f"**Contract authority**: `{causal.get('contract_authority')}` · **Causality class**: `{rc.get('causality_class')}`."
            )
            if cf:
                parts.append(
                    f"**Counterfactual verification (`{cf.get('method')}`)**: {cf.get('intervention')} "
                    f"(baseline_failed={cf.get('baseline_failed')}, intervened_failed={cf.get('intervened_failed')}, "
                    f"necessary={cf.get('necessary')}, sufficient={cf.get('sufficient')})."
                )
            unc = items(causal.get("uncertainty_resolution_plan"), 4)
            if unc:
                parts.append("**What remains uncertain**:\n" + "\n".join(f"- {u}" for u in unc))
            else:
                parts.append("**What remains uncertain**: Application reachability, production input distribution, and unmodeled external runtime state remain outside static proof scope.")
        else:
            parts.append(item.condition)
            parts.append("**What remains uncertain**: External caller contracts, runtime reachability, and any files outside the bounded inspection scope remain unverified.")
        return "\n\n".join(parts), extra_citations

    if focus == "assumptions":
        parts = [f"**Broken interaction assumption for `{item.code}`** (`{item.location.path}:{item.location.start}`):"]
        if causal:
            rc = mapping(causal.get("root_cause"))
            fl = mapping(causal.get("failure_location"))
            parts.append(f"- **Violated invariant**: {causal.get('violated_invariant')}")
            parts.append(
                f"- **Why locally valid pieces fail together**: `{rc.get('path')}:{rc.get('function') or 'module'}` (line {rc.get('line')}) "
                f"establishes a state or postcondition that conflicts with the assumption required at `{fl.get('path')}:{fl.get('line')}`."
            )
            comps = [c for c in items(causal.get("competing_explanations"), 4) if isinstance(c, dict)]
            if comps:
                parts.append("**Competing contractual assumptions**:\n" + "\n".join(
                    f"- `{c.get('hypothesis_id')}` (authority=`{c.get('authority')}`): {c.get('claim')}"
                    for c in comps
                ))
        else:
            parts.append(f"- **Invariant / assumption**: {remediation['why']}")
            parts.append(f"- **Trigger condition**: {remediation['when']}")
        return "\n\n".join(parts), extra_citations

    if focus == "intent_check":
        authority = causal.get("contract_authority") if causal else ("PROVEN_REQUIREMENT" if item.state == "VERIFIED_STATIC_DEFECT" else "INFERRED_EXPECTATION")
        parts = [f"**Defect vs intentional behavior (`{item.code}` at `{item.location.path}:{item.location.start}`)**:"]
        if authority == "PROVEN_REQUIREMENT":
            parts.append(
                f"- **Contract classification**: `PROVEN_REQUIREMENT` (state=`{item.state}`). The behavior directly violates a language/runtime, "
                "resource-ownership, exception-preservation, schema, or explicit test/type invariant — it is **not** merely stylistic."
            )
        else:
            parts.append(
                f"- **Contract classification**: `INFERRED_EXPECTATION` (state=`{item.state}`). The static engine observed a semantic anomaly, "
                "but could not independently prove from explicit contracts/tests alone whether callers rely on this behavior intentionally."
            )
        if causal:
            unc = items(causal.get("uncertainty_resolution_plan"), 4)
            if unc:
                parts.append("**Evidence needed to distinguish intentional design from defect**:\n" + "\n".join(f"- {u}" for u in unc))
        else:
            parts.append("**Evidence needed**: Inspect explicit caller contracts, API documentation, and unit tests to confirm whether this edge-case behavior is intentionally specified.")
        return "\n\n".join(parts), extra_citations

    if focus == "falsification":
        parts = [f"**Falsification criteria — what evidence would disprove `{item.code}` at `{item.location.path}:{item.location.start}`**:"]
        if causal:
            rc = mapping(causal.get("root_cause"))
            cf = mapping(rc.get("counterfactual"))
            parts.append(
                f"1. **Unreachability proof**: Demonstrating that callers can never reach `{rc.get('path')}:{rc.get('line')}` with the triggering state `{causal.get('triggering_condition')}`."
            )
            if cf:
                parts.append(
                    f"2. **Refuting the modeled counterfactual (`{cf.get('method')}`)**: Showing that an unmodeled runtime wrapper, interceptor, or middleware prevents `{cf.get('intervention')}` from changing the outcome."
                )
            unc = items(causal.get("uncertainty_resolution_plan"), 4)
            if unc:
                parts.append("3. **Domain/contract refutation**:\n" + "\n".join(f"- {u}" for u in unc))
        else:
            parts.append(
                f"1. Proving the triggering condition (`{remediation['when']}`) is unreachable under all valid runtime callers.\n"
                "2. Showing an explicit upstream contract or runtime guard outside the bounded slice enforces the invariant."
            )
        return "\n\n".join(parts), extra_citations

    if focus == "guard_critique":
        parts = [f"**Why a local defensive guard can fail to solve `{item.code}` (`{item.location.path}:{item.location.start}`)**:"]
        if causal:
            rc = mapping(causal.get("root_cause"))
            fl = mapping(causal.get("failure_location"))
            masking = [c for c in items(causal.get("competing_explanations"), 6) if isinstance(c, dict) and c.get("masks_upstream_defect")]
            if masking:
                for m in masking:
                    parts.append(f"- **Masking risk (`{m.get('hypothesis_id')}`)**: {m.get('claim')}")
                    for ev in items(m.get("supporting_evidence"), 3):
                        parts.append(f"  - Evidence: {ev}")
            elif rc.get("distinct_from_failure_site"):
                parts.append(
                    f"- The apparent failure at `{fl.get('path')}:{fl.get('line')}` is downstream of origin `{rc.get('path')}:{rc.get('line')}`. "
                    "A local guard at the failure site suppresses the immediate symptom while leaving the upstream contract violation or corrupted state intact for other consumers."
                )
            else:
                parts.append(
                    f"- Suppressing the immediate symptom at `{fl.get('path')}:{fl.get('line')}` without restoring `{causal.get('violated_invariant')}` "
                    "can turn an observable error into silent state corruption, lost primary exceptions, or leaked resources."
                )
        else:
            parts.append(
                f"- Adding a local guard at `{item.location.path}:{item.location.start}` only blocks the local failure site without correcting the upstream condition: {remediation['why']}"
            )
        return "\n\n".join(parts), extra_citations

    if focus == "state_origin":
        parts = [f"**First inconsistent state transition for `{item.code}`**:"]
        if causal:
            chain = [s for s in items(causal.get("propagation_chain"), 8) if isinstance(s, dict)]
            origin = next((s for s in chain if s.get("role") == "ORIGIN"), chain[0] if chain else None)
            if origin:
                parts.append(
                    f"- **First divergence (`ORIGIN`)**: `{origin.get('path')}:{origin.get('line')}` in `{origin.get('function') or 'module'}` — {origin.get('fact')}."
                )
            if len(chain) > 1:
                parts.append("**Subsequent state-propagation steps**:\n" + "\n".join(
                    f"- [{s.get('role')}] `{s.get('path')}:{s.get('line')}` (`{s.get('function') or 'module'}`): {s.get('fact', '')}"
                    for s in chain[1:]
                ))
        else:
            rc_line = item.dependency_lines[0] if item.dependency_lines else item.location.start
            parts.append(
                f"- **Earliest recorded contributing line**: `{item.location.path}:{rc_line}` leading to `{item.location.path}:{item.location.start}` (`{item.condition}`)."
            )
        return "\n\n".join(parts), extra_citations

    if focus == "certainty":
        cf = mapping(mapping(causal.get("root_cause")).get("counterfactual")) if causal else {}
        replay_flag = bool(cf.get("replay_executed")) if cf else (item.state == "VERIFIED_STATIC_DEFECT")
        parts = [
            f"**Epistemic assessment for `{item.code}` (`{item.location.path}:{item.location.start}`)**:",
            f"- **Formal state**: `{item.state}` (concrete witness replay executed: `{replay_flag}`"
            + (f", counterfactual method: `{cf.get('method')}`" if cf.get("method") else "")
            + ").",
        ]
        if item.state == "VERIFIED_STATIC_DEFECT":
            parts.append("- **What is established**: An independently attested static contract/witness proof holds for the exact pinned source bytes.")
        else:
            parts.append(
                "- **Why this is NOT absolute certainty**: This finding is `CONDITIONAL` — static analysis established the local/cross-module defect mechanism "
                "and counterfactual under modeled semantics, while runtime reachability, external caller invariants, and unanalyzed repository files remain incomplete evidence."
            )
        if report is not None:
            cov = report.coverage
            parts.append(
                f"- **Evidence coverage bounds**: Screened {cov.screened_files} of {cov.eligible_files} eligible source files; "
                f"dispatched {cov.dispatched_files} to deep verification; {cov.pending_files} pending; "
                f"{cov.unsupported_source_files} unsupported source files."
            )
        return "\n\n".join(parts), extra_citations

    return f"`{item.function or item.location.path}` at line {item.location.start}. {item.condition}", extra_citations


def _format_scan_findings_fallback(scan_findings, focus: str, scan_id: str | None) -> tuple[str, str, str, list[dict]]:
    """Synthesize deterministic answers from recorded scan FindingModel records when CausalInvestigation has no hypotheses."""
    if not scan_findings:
        return "", "", "", []
    primary = scan_findings[0]
    ev_rows = list(primary.get("evidences") or [])
    primary_ev = ev_rows[0] if ev_rows else {}
    fpath = primary_ev.get("file_path")
    fstart = primary_ev.get("start_line")
    fend = primary_ev.get("end_line")
    inspector = f"/deepresolve/evidence?findingId={primary['id']}"
    citations = [
        reference(ev.get("file_path"), ev.get("start_line"), ev.get("end_line"),
                  ref=f"finding:{primary['id']}", href=inspector,
                  label=f"{primary['severity']} · {primary['source_tool']}", snippet=ev.get("code_snippet"))
        for ev in ev_rows[:4]
    ]
    for other in scan_findings[1:5]:
        o_ev = (other.get("evidences") or [{}])[0]
        citations.append(reference(
            o_ev.get("file_path"), o_ev.get("start_line"), o_ev.get("end_line"),
            ref=f"finding:{other['id']}", href=f"/deepresolve/evidence?findingId={other['id']}",
            label=f"{other['severity']} · {other['title'][:80]}",
        ))

    loc_str = f"`{fpath}:{fstart}`" if fpath and fstart else f"`{fpath}`" if fpath else "recorded scan artifact"
    if focus == "overview":
        rows = [
            f"- **[{f['severity']}] {f['title']}** ({f['source_tool']}) at `{(f['evidences'][0]['file_path'] + ':' + str(f['evidences'][0]['start_line'])) if f.get('evidences') and f['evidences'][0].get('file_path') else 'scan'}` — {f['description'][:220]}"
            for f in scan_findings[:6]
        ]
        return (
            "RECORDED",
            "Recorded repository findings",
            f"The pinned scan recorded {len(scan_findings)} confirmed finding(s) ranked by severity:\n\n" + "\n".join(rows),
            citations,
        )
    if focus == "cause":
        return (
            "RECORDED",
            "Root cause of highest-severity recorded finding",
            f"**Highest-severity recorded finding**: [{primary['severity']}] **{primary['title']}** (`{primary['rule_id']}` via `{primary['source_tool']}`) at {loc_str}.\n\n"
            f"**Recorded cause**: {primary['description']}\n\n"
            f"**Note**: This finding comes from static scanner evidence (`{primary['source_tool']}`); an independent cross-module causal witness was not established for this defect.",
            citations,
        )
    if focus == "subject":
        files = sorted({ev["file_path"] for f in scan_findings[:6] for ev in f.get("evidences", []) if ev.get("file_path")})
        return (
            "RECORDED",
            "Contributing files and evidence locations",
            f"**Primary finding location**: {loc_str} (`{primary['title']}`).\n\n"
            f"**Files carrying recorded findings**: " + (", ".join(f"`{p}`" for p in files[:8]) or "none recorded") + ".",
            citations,
        )
    if focus == "conditions":
        ctx = primary_ev.get("context_notes") or primary["description"]
        return (
            "CONDITIONAL",
            "Recorded triggering conditions",
            f"**Finding**: {primary['title']} at {loc_str}.\n\n**Recorded condition / context**: {ctx}\n\n"
            "Exact runtime input reachability and exploitability depend on deployment configuration and caller paths outside static scanner scope.",
            citations,
        )
    if focus == "upstream":
        return (
            "CONDITIONAL",
            "Upstream vs local defect attribution",
            f"**Apparent failure / risk site**: {loc_str} (`{primary['title']}`).\n\n"
            "Static scanner evidence alone identifies the local violation site (`" + primary["rule_id"] + "`), not whether an upstream producer or configuration source introduced the defective state. "
            "Inspect callers, configuration inputs, and upstream data producers before applying only a local defensive guard.",
            citations,
        )
    if focus == "repair":
        mit = primary.get("mitigation") or "Restore the violated invariant at the recorded location and add a regression test covering both failing and safe paths."
        return (
            "RECORDED",
            "Minimal correction scope (no replacement code)",
            f"**Target defect**: [{primary['severity']}] {primary['title']} at {loc_str}.\n\n"
            f"- **WHY**: {primary['description']}\n"
            f"- **WHERE**: {loc_str} (lines {fstart}–{fend or fstart})\n"
            f"- **WHAT must change**: {mit}\n"
            f"- **HOW to verify**: Add a targeted regression test reproducing the recorded condition and re-run the pinned scan.\n\n"
            "No replacement code is generated; the developer retains implementation authority.",
            citations,
        )
    if focus == "verification":
        return (
            "RECORDED",
            "Supporting evidence and remaining uncertainty",
            f"**What establishes this conclusion**: Confirmed finding `{primary['id']}` produced by deterministic detector `{primary['source_tool']}` (`{primary['rule_id']}`) grounded in pinned source {loc_str}.\n\n"
            "**What remains uncertain**: Runtime reachability, external input constraints, and any files or languages outside the completed scanner/investigation scope remain unverified.",
            citations,
        )
    return "", "", "", []


def investigation_answer(report, focus, *, scan_findings=(), scan_id=None, question: str | None = None):
    """Render persisted results without promoting witnesses into incidents."""
    supported = [hypothesis for hypothesis in report.hypotheses if hypothesis.state != "UNRESOLVED"]
    descriptions = [f"`{item.function or item.location.path}` at line {item.location.start}. {item.condition}"
                    for item in supported[:10]]
    details = [f"Verified {report.coverage.verified_files} source files at revision {report.revision[:12]}."]
    coverage = report.coverage
    if coverage.scope != "unknown":
        if coverage.previously_dispatched:
            details.append(f"This answer covers a new batch. Earlier turns dispatched {coverage.previously_dispatched} files.")
        if coverage.pending_files and coverage.scope == "repository":
            details.append(f"{coverage.pending_files} files remain in this inventory. Ask “Continue the investigation” for another bounded batch.")
        details.append(f"Screened {coverage.screened_files} of {coverage.eligible_files} eligible files; "
                       f"sent {coverage.dispatched_files} of {coverage.eligible_files} eligible files "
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

    # Compositional reasoning synthesizer for comparative, what-if, provenance-audit, and entity-targeted questions
    if focus == "reasoned" and question:
        from app.services.chat_reasoner import synthesize_reasoned_answer
        reasoned = synthesize_reasoned_answer(question, report, scan_findings=scan_findings)
        if reasoned is not None:
            return answer(
                reasoned["status"],
                reasoned["title"],
                reasoned["markdown"],
                citations=reasoned.get("citations") or [],
                details=details,
            )

    citations = [reference(item.location.path, item.location.start, item.location.end, ref=item.location.blob,
                           label=item.state) for item in supported[:10]]
    for position, item in enumerate(supported[:10]):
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

    # If CausalInvestigation produced no supported hypotheses, surface confirmed scan findings truthfully
    if not supported and scan_findings and focus in {"overview", "cause", "subject", "conditions", "upstream", "repair", "verification"}:
        fb_status, fb_title, fb_text, fb_cites = _format_scan_findings_fallback(scan_findings, focus, scan_id)
        if fb_text:
            return answer(fb_status, fb_title, fb_text, citations=[*fb_cites, *citations], details=details)

    if focus == "unsupported_scope":
        return answer(
            "UNKNOWN",
            "Outside non-agentic analytical scope",
            "RepoLens is strictly a non-agentic, LLM-independent analytical instrument pinned to static source revisions. "
            "It cannot generate replacement code, edit source files, or verify live production traffic, user counts, or runtime telemetry. "
            "Ask for the **minimal correction scope** to inspect the exact violated invariant, fault slice, and independent verification checklist while keeping implementation authority with the developer.",
            citations=citations,
            details=details,
        )

    if focus == "coverage":
        cov = report.coverage
        unscreened = max(0, cov.eligible_files - cov.screened_files)
        cov_lines = [
            f"**Explicit coverage and unanalyzed areas for revision `{report.revision[:12]}`**:",
            f"- **Eligible supported source files (Python/JS/TS/TSX)**: `{cov.eligible_files}`",
            f"- **Lightweight repo-wide semantic screening**: `{cov.screened_files}` screened (`{unscreened}` unscreened)",
            f"- **Deep bounded verification**: `{cov.dispatched_files}` dispatched, `{cov.verified_files}` source-verified, **`{cov.pending_files}` still pending deep analysis**",
            f"- **Unsupported source languages** (not parsed by deterministic correctness engines): `{cov.unsupported_source_files}` file(s)",
            f"- **Skipped / truncated analysis points**: `{cov.skipped_path_anchors}` skipped Python path anchors, `{cov.unmodeled_functions}` unmodeled JS/TS functions, `{cov.unresolved_candidates}` unresolved candidates, `{cov.omitted_hypotheses}` omitted hypotheses",
        ]
        if "CROSS_LANGUAGE_DYNAMIC_BOUNDARY_UNRESOLVED" in report.limitations:
            cov_lines.append("- **Unresolved cross-language boundaries**: Dynamic or ambiguous HTTP URLs/payloads were intentionally left `UNRESOLVED` rather than guessed.")
        if not cov.inventory_complete:
            cov_lines.append("- **Repository inventory incomplete**: The sealed snapshot inventory hit its entry bound before enumerating every file.")
        cov_lines.append(
            "**Not analyzed by static inspection**: live database contents/schemas, runtime environment variables, third-party external APIs, network topology, and dynamic runtime reflection."
        )
        return answer("RECORDED" if report.evidence else "UNKNOWN", "Unanalyzed areas and coverage boundaries", "\n\n".join(cov_lines), citations=citations, details=details)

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
    elif focus in {"cause", "subject", "conditions", "upstream", "repair", "verification",
                   "assumptions", "intent_check", "falsification", "guard_critique", "state_origin", "certainty"} and supported:
        titles = {
            "cause": "Root cause analysis",
            "subject": "Contributing files, functions and dependencies",
            "conditions": "Triggering conditions",
            "upstream": "Upstream vs local attribution",
            "repair": "Minimal correction scope",
            "verification": "Supporting evidence and uncertainty",
            "assumptions": "Broken interaction assumptions",
            "intent_check": "Defect vs intentional behavior assessment",
            "falsification": "Evidence that would disprove this explanation",
            "guard_critique": "Why a local defensive guard is insufficient",
            "state_origin": "First inconsistent state transition",
            "certainty": "Certainty and evidence completeness",
        }
        title = titles[focus]
        focused_blocks = []
        for idx, item in enumerate(supported[:3]):
            block, extra = _format_causal_focus(item, focus, report=report if idx == 0 else None)
            if idx == 0 and focus in {"cause", "subject", "verification", "repair"} and descriptions[0] not in block:
                # Preserve detailed certificate notes (e.g., polynomial/range reduction) alongside structured causal brief
                if len(descriptions[0]) > len(f"`{item.function or item.location.path}` at line {item.location.start}. {item.condition}"):
                    block = block + "\n\n" + descriptions[0]
            focused_blocks.append(block)
            citations.extend(extra)
        text = "\n\n".join(focused_blocks)
        if focus == "repair":
            text += "\n\nNo correction has been independently verified. No replacement implementation was generated; the developer retains implementation authority."
        else:
            text += "\n\nApplication reachability, incident occurrence, and critical severity remain unverified."
        if report.disprovals:
            checks = {"ZERO_DIVISOR": "A zero divisor", "MISSING_MAPPING_KEY": "A missing dictionary key",
                      "INDEX_OUT_OF_RANGE": "An out-of-range index"}
            for proof in report.disprovals[:5]:
                loc = proof.location
                failure = checks.get(proof.code, "The checked failure")
                text += f"\n\n{failure} is ruled out at `{loc.path}:{loc.start}`. {proof.assumption}"
                citations.append(reference(loc.path, loc.start, ref=loc.blob, label="Guard proof"))
                citations.extend(reference(site.path, site.start, ref=site.blob, label="Guard or value definition")
                                 for site in proof.dependencies if (site.path, site.start) != (loc.path, loc.start))
        return answer(report.status, title, text, citations=citations, details=details)
    elif focus == "repair":
        title = "Correction and validation"
        text = "No correction can be attributed to the current investigation results."
    elif focus == "alternatives":
        title = "Competing explanations and alternative components"
        unresolved = [item for item in report.hypotheses if item.state == "UNRESOLVED"]
        count = max(len(unresolved), report.coverage.unresolved_candidates)
        comp_blocks = []
        for item in supported[:3]:
            ce = (item.witness or {}).get("causal_explanation") if isinstance(item.witness, dict) else None
            if isinstance(ce, dict):
                comps = [c for c in items(ce.get("competing_explanations"), 4) if isinstance(c, dict)]
                if comps:
                    comp_blocks.append(
                        f"**Competing causal paths for `{item.code}` (`{item.location.path}:{item.location.start}`)**:\n"
                        + "\n".join(f"- `{c.get('hypothesis_id')}` ({c.get('causality_class')}, masks_upstream={c.get('masks_upstream_defect')}): {c.get('claim')}" for c in comps)
                    )
        if len(supported) > 1:
            others = [f"`{h.location.path}:{h.location.start}` (`{h.code}`)" for h in supported[1:5]]
            comp_blocks.append("**Other independent components with supported failure mechanisms in this snapshot**: " + ", ".join(others) + ".")
        base_text = (f"{count} source candidates remain unresolved. The bounded analysis did not establish a failure for them." if count else
                     "The covered source yielded no unresolved competing hypothesis." if report.evidence else
                     "No authoritative source was available to evaluate competing explanations.")
        text = ("\n\n".join(comp_blocks) + "\n\n" + base_text) if comp_blocks else base_text
        details.extend(f"{item.location.path}:{item.location.start} · {item.condition}" for item in unresolved[:5])
    else:
        title = {"cause": "Failure conditions", "subject": "Responsible source locations",
                 "conditions": "Triggering conditions", "upstream": "Upstream attribution",
                 "verification": "Source and reasoning verification"}.get(focus, "Causal investigation")
        text = ("The investigation examined verified source and did not establish a supported failure condition in its bounded scope."
                if report.evidence else "The investigation could not obtain authoritative source for this snapshot.")
    if descriptions:
        text = (text + "\n\n" if focus in {"repair", "alternatives", "impact"} else "") + "\n\n".join(descriptions)
        if scan_findings and focus == "overview":
            fb_lines = [
                f"- **[{f['severity']}] {f['title']}** ({f['source_tool']}) at `{(f['evidences'][0]['file_path'] + ':' + str(f['evidences'][0]['start_line'])) if f.get('evidences') and f['evidences'][0].get('file_path') else 'scan'}`"
                for f in scan_findings[:4]
            ]
            text += "\n\n**Also recorded by pinned scan detectors**:\n" + "\n".join(fb_lines)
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


def _report_from_scan_causal_intelligence(scan):
    """Materialize a read-only causal-investigation view from persisted scan causal_intelligence."""
    from types import SimpleNamespace

    meta = mapping(scan.model_metadata)
    ci = mapping(meta.get("causal_intelligence"))
    sem_cov = mapping(ci.get("semantic_coverage"))
    rev = str(scan.commit_hash or ci.get("revision") or "")

    def _loc(path: str, line: int | None, blob: str | None = None):
        ln = int(line) if isinstance(line, int) and line > 0 else 1
        return SimpleNamespace(path=str(path or ""), start=ln, end=ln, blob=blob)

    hyps = []
    evidence_items = []
    seen_ev_paths: set[str] = set()

    for p in items(ci.get("verified_contract_proofs"), 24):
        if not isinstance(p, dict) or not p.get("path"):
            continue
        loc = _loc(p["path"], p.get("line"), p.get("blob"))
        hyps.append(SimpleNamespace(
            code=str(p.get("code") or "VERIFIED_CONTRACT_DEFECT"),
            location=loc,
            state="VERIFIED_STATIC_DEFECT",
            function=p.get("function"),
            condition=str(p.get("condition") or p.get("symptom") or "Verified static contract defect"),
            dependency_lines=[],
            witness={
                "causal_explanation": p.get("causal_explanation") or {},
                "evidence_class": p.get("evidence_class") or "SCOPED_MATHEMATICAL_PROOF",
                "engine": p.get("engine") or "ATTESTED_CONTRACT_ENGINE",
                "certificate": p.get("certificate") or {},
            },
            counter_evidence=[],
        ))
        if p["path"] not in seen_ev_paths:
            seen_ev_paths.add(p["path"])
            evidence_items.append(loc)

    for c in items(ci.get("admitted_conclusions"), 32):
        if not isinstance(c, dict) or not c.get("path"):
            continue
        loc = _loc(c["path"], c.get("line"), c.get("blob"))
        state = str(c.get("state") or "CONDITIONAL")
        if state not in {"VERIFIED_STATIC_DEFECT", "CONDITIONAL", "UNRESOLVED"}:
            state = "CONDITIONAL"
        hyps.append(SimpleNamespace(
            code=str(c.get("code") or "CAUSAL_DEFECT"),
            location=loc,
            state=state,
            function=c.get("function") or c.get("root_cause_function"),
            condition=str(c.get("symptom") or c.get("violated_invariant") or "Admitted causal conclusion"),
            dependency_lines=[],
            witness={
                "causal_explanation": c.get("causal_explanation") or {},
                "evidence_class": c.get("evidence_class") or "ABSTRACT_OPERATIONAL_MODEL",
                "engine": c.get("engine") or "COMPOSITIONAL_CAUSAL_ENGINE",
                "contract_authority": c.get("contract_authority") or "PROVEN_REQUIREMENT",
            },
            counter_evidence=[],
        ))
        if c["path"] not in seen_ev_paths:
            seen_ev_paths.add(c["path"])
            evidence_items.append(loc)

    for fl in items(ci.get("semantic_flows"), 16):
        if not isinstance(fl, dict) or not fl.get("sink_file"):
            continue
        loc = _loc(fl["sink_file"], fl.get("sink_line"), None)
        hyps.append(SimpleNamespace(
            code=f"SEMANTIC_FLOW_{fl.get('sink_kind') or 'SINK'}",
            location=loc,
            state="CONDITIONAL",
            function=fl.get("sink_function") or fl.get("source_function"),
            condition=(
                f"Unsanitized {fl.get('source_kind')} -> {fl.get('sink_kind')} flow from "
                f"{fl.get('source_file')}:{fl.get('source_line')} to {fl.get('sink_file')}:{fl.get('sink_line')}"
            ),
            dependency_lines=[],
            witness={
                "causal_explanation": {
                    "defect_code": f"SEMANTIC_FLOW_{fl.get('sink_kind') or 'SINK'}",
                    "observable_symptom": f"Tainted data from {fl.get('source_kind')} reaches {fl.get('sink_kind')}",
                    "failure_location": {"path": fl.get("sink_file"), "line": fl.get("sink_line"), "function": fl.get("sink_function")},
                    "root_cause": {
                        "path": fl.get("source_file"),
                        "line": fl.get("source_line"),
                        "function": fl.get("source_function"),
                        "blame": "UPSTREAM_SOURCE",
                        "distinct_from_failure_site": fl.get("source_file") != fl.get("sink_file") or fl.get("source_line") != fl.get("sink_line"),
                    },
                    "contract_authority": "PROVEN_REQUIREMENT",
                },
                "evidence_class": "ABSTRACT_OPERATIONAL_MODEL",
                "engine": "SEMANTIC_SECURITY_FLOW_ENGINE",
            },
            counter_evidence=[],
        ))
        if fl["sink_file"] not in seen_ev_paths:
            seen_ev_paths.add(fl["sink_file"])
            evidence_items.append(loc)

    engines = []
    eng_statuses = mapping(ci.get("engine_statuses"))
    if eng_statuses:
        for eng_name, st in sorted(eng_statuses.items()):
            if isinstance(st, dict):
                engines.append(SimpleNamespace(
                    engine=eng_name,
                    path=None,
                    status=str(st.get("status") or "UNKNOWN"),
                    observations=int(st.get("observations") or 0),
                ))
    else:
        for eng_name, cnt in sorted(mapping(ci.get("engines_executed")).items()):
            engines.append(SimpleNamespace(engine=eng_name, path=None, status="COMPLETED", observations=int(cnt or 0)))

    index_cov = mapping(meta.get("index_coverage"))
    eligible = int(sem_cov.get("eligible_source_files") or ci.get("files_screened") or 0)
    screened = int(sem_cov.get("screened_files") or ci.get("files_screened") or 0)
    dispatched = int(sem_cov.get("deeply_analyzed_files") or ci.get("files_analyzed") or 0)
    verified = int(sem_cov.get("verified_files") or 0)
    pending = int(sem_cov.get("pending_files") if sem_cov.get("pending_files") is not None else max(0, eligible - dispatched))
    unsupported = int(sem_cov.get("unsupported_files") or 0)
    completeness = str(sem_cov.get("semantic_completeness_status") or ("PARTIAL" if dispatched > 0 else "LIMITED"))
    inv_complete = bool(index_cov.get("complete", pending == 0))

    cov = SimpleNamespace(
        scope="repository",
        eligible_files=eligible,
        screened_files=screened,
        dispatched_files=dispatched,
        verified_files=verified,
        pending_files=pending,
        unsupported_source_files=unsupported,
        skipped_path_anchors=0,
        unmodeled_functions=0,
        unresolved_candidates=0,
        omitted_candidates=0,
        omitted_hypotheses=0,
        previously_dispatched=0,
        inventory_complete=inv_complete,
        semantic_completeness_status=completeness,
    )
    status = "RECORDED" if any(h.state == "VERIFIED_STATIC_DEFECT" for h in hyps) else ("CONDITIONAL" if hyps else "UNKNOWN")
    return SimpleNamespace(
        revision=rev,
        status=status,
        hypotheses=hyps,
        disprovals=[],
        evidence=evidence_items,
        engines=engines,
        dependencies=[],
        dependency_slices=[],
        limitations=list(items(ci.get("limitations"), 16)),
        coverage=cov,
    )


def _scan_reasoned_answer(db, scan, user, context):
    from app.services.chat_reasoner import synthesize_reasoned_answer

    report = _report_from_scan_causal_intelligence(scan)
    confirmed_q = db.query(FindingModel).filter(
        FindingModel.scan_id == scan.id,
        FindingModel.verification_verdict == "CONFIRMED",
    )
    total_confirmed = confirmed_q.count()
    rows = confirmed_q.order_by(FindingModel.id).limit(20).all()
    scan_findings = []
    for row in rows[:8]:
        evs = db.query(EvidenceModel).filter(EvidenceModel.finding_id == row.id).order_by(EvidenceModel.id).limit(3).all()
        scan_findings.append({
            "id": row.id,
            "severity": str(row.severity).upper(),
            "title": row.title,
            "description": row.description,
            "mitigation": row.mitigation_guidance,
            "rule_id": row.rule_id,
            "source_tool": row.source_tool,
            "evidences": [{"file_path": ev.file_path, "start_line": ev.start_line, "end_line": ev.end_line} for ev in evs],
        })
    report.coverage.total_confirmed_findings = total_confirmed
    question = str(context.get("question") or "")
    reasoned = synthesize_reasoned_answer(question, report, scan_findings=scan_findings)
    cov = report.coverage
    details = [
        f"Semantic completeness: {cov.semantic_completeness_status} ({cov.dispatched_files}/{cov.eligible_files} eligible files deeply analyzed; {cov.verified_files} verified-witness; {cov.pending_files} pending).",
        *[f"{e.engine} · {e.status} ({e.observations})" for e in report.engines[:6]],
    ]
    if report.limitations:
        details.append("Limitations: " + ", ".join(dict.fromkeys(report.limitations[:4])))
    if reasoned is not None:
        return answer(
            reasoned["status"],
            reasoned["title"],
            reasoned["markdown"],
            citations=reasoned.get("citations") or [reference(href="/scans/" + scan.id, label="Open saved scan")],
            details=details,
        )
    return critical_review_answer(db, scan, user, {**context, "intent": "critical_review", "review_focus": "overview"})


def compose_answer(db, scan, user, context):
    intent = context["intent"]
    if intent == "scan_reasoned":
        return _scan_reasoned_answer(db, scan, user, context)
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
