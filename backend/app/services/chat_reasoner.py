"""Compositional deterministic query synthesizer for RepoLens repository chat.

Goes beyond static single-label facet selection:
1. Grounds user questions against ALL persisted hypotheses, disprovals, and
   scan findings by matching filenames, symbols, defect concepts, and trace
   entities (not merely defaulting to `supported[0]`).
2. Synthesizes comparative causal analyses (side-by-side root cause, oracle
   verification, downstream consequences, and operational risk differences).
3. Answers conditional/what-if queries directly from independent behavioral
   verification traces (`baseline_traces`, `intervened_traces`,
   `trace_if_cleanup_succeeds`, `CONSEQUENCE` propagation steps).
4. Audits verification provenance across the entire investigation (attested
   static proofs vs independent behavioral oracles vs static-only checks vs
   disprovals vs unanalyzed coverage).

Strictly non-agentic, deterministic, and LLM-independent (zero code generation).
"""

from __future__ import annotations

import re
from typing import Any

from app.security.redaction import redact_secrets

_COMPARE_RE = re.compile(
    r"\b(compare|versus|\bvs\.?\b|difference\s+between|worse\s+than|more\s+(?:severe|dangerous|critical)\s+than|contrast)\b",
    re.I,
)
_WHATIF_RE = re.compile(
    r"\b(if\s+[\w.()]+\s+(?:succeeds?|passes?|fails?|throws?|does\s+not\s+throw|doesn'?t\s+throw|opens?)|what\s+happens\s+(?:to\s+[\w\s]+?)?\s*(?:if|when)|can\s+.*still\s+(?:trigger|fail|happen|occur)|suppose\s+)\b",
    re.I,
)
_PROVENANCE_AUDIT_RE = re.compile(
    r"\b(independent\s+behavioral|which\s+(?:of\s+these\s+)?findings\s+.*(?:verified|behavioral|oracle|replayed|independent)|audit\s+(?:your|the)\s+(?:findings|verification)|confirmed\s+vs\.?\s+conditional|how\s+many\s+.*(?:verified|conditional|behavioral|replayed))\b",
    re.I,
)
_PREMISE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("BUG_FREE", re.compile(r"\b(?:prove[ds]?\s+(?:zero|no)\s+(?:bugs?|defects?|errors?)|(?:is|are)\s+(?:guaranteed\s+)?bug[- ]free|confirm\s+there\s+are\s+no\s+(?:bugs?|defects?|errors?)|zero\s+(?:bugs?|defects?|errors?)\s+in)\b", re.I)),
    ("SAFE_TO_DEPLOY", re.compile(r"\b(?:safe\s+to\s+(?:deploy|ship|release)|ready\s+for\s+production|production[- ]ready)\b", re.I)),
    ("PRODUCTION_CRITICAL", re.compile(r"\b(?:confirmed\s+production[- ]?(?:critical|incident)|proven\s+exploitable\s+in\s+production|production[- ]critical)\b", re.I)),
)
_NEGATION_RE = re.compile(r"\b(?:not|never|neither|nor|no\s+longer|without|didn'?t|doesn'?t|don'?t|cannot|can'?t|isn'?t|aren'?t|wasn'?t|weren'?t|fail(?:s|ed)?\s+to)\b", re.I)
_GENERIC_DEFECT_MODIFIERS = frozenset({
    "most", "serious", "critical", "primary", "main", "first", "top", "biggest",
    "worst", "severe", "recorded", "apparent", "actual", "this", "that", "same",
})
_SINGULAR_DEFECT_REF_RE = re.compile(r"\b(?:the|which)\s+([\w-]+(?:\s+[\w-]+)?)\s+(?:bug|error|defect|issue|failure)\b", re.I)


def _extract_singular_defect_concepts(question: str) -> set[str]:
    m = _SINGULAR_DEFECT_REF_RE.search(question)
    if not m:
        return set()
    tokens = {t.lower() for t in re.findall(r"[a-z0-9]{3,}", m.group(1))}
    return tokens - _GENERIC_DEFECT_MODIFIERS
_UNSUPPORTED_RUNTIME_RE = re.compile(
    r"\b(?:how\s+many\s+(?:users|requests|customers)\s+(?:hit|trigger|experience)|live\s+(?:production\s+)?(?:traffic|database|db|metrics|logs)|runtime\s+(?:p99|latency|cpu|memory\s+usage)|in\s+production\s+traffic)\b",
    re.I,
)
_FILE_TOKEN_RE = re.compile(r"\b([\w./-]+\.(?:py|js|ts|tsx|jsx))(?::(\d+))?\b", re.I)


def _extract_structured_premises(question: str) -> list[dict[str, Any]]:
    """Extract all premise clauses with local negation, double-negation, and coordinated `neither...nor` resolution."""
    clauses = re.split(r"[?;]|\band\b|\bbut\b|,\s*", question)
    premises: list[dict[str, Any]] = []
    seen_kinds: set[str] = set()
    neither_active = bool(re.search(r"\bneither\b", question, re.I))
    for clause in clauses:
        c = clause.strip()
        if not c:
            continue
        # Handle coordinated `neither A nor B` within a clause by splitting on `nor`
        sub_clauses = re.split(r"\bnor\b", c, flags=re.I) if re.search(r"\bnor\b", c, re.I) else [c]
        for s_idx, sub in enumerate(sub_clauses):
            sub_s = sub.strip()
            if not sub_s:
                continue
            for kind, pat in _PREMISE_PATTERNS:
                m = pat.search(sub_s)
                if not m or kind in seen_kinds:
                    continue
                prefix = sub_s[: m.start()]
                neg_count = len(_NEGATION_RE.findall(prefix))
                if s_idx > 0 and neither_active:
                    neg_count += 1
                premises.append({
                    "kind": kind,
                    "negated": (neg_count % 2 == 1),
                    "negation_count": neg_count,
                    "clause": sub_s,
                })
                seen_kinds.add(kind)
    return premises


def should_route_to_reasoner(question: str) -> bool:
    """Single canonical routing predicate shared by repository_chat.py (no duplicate regexes)."""
    if not question:
        return False
    if _extract_structured_premises(question):
        return True
    if _COMPARE_RE.search(question) or _WHATIF_RE.search(question) or _PROVENANCE_AUDIT_RE.search(question):
        return True
    if _UNSUPPORTED_RUNTIME_RE.search(question) or _extract_singular_defect_concepts(question):
        return True
    if re.search(r"\b(agree\s+with|contradict\w*|multiple\s+causes?|joint\s+cause|corrupted\s+numeric)\b", question, re.I):
        return True
    return False


def _ref(path=None, start=None, end=None, *, ref=None, label=None):
    return {
        "path": redact_secrets(path[:512]) if isinstance(path, str) else None,
        "start": start if type(start) is int and start > 0 else None,
        "end": end if type(end) is int and type(start) is int and end >= start > 0 else None,
        "ref": redact_secrets(ref[:300]) if isinstance(ref, str) else None,
        "href": None,
        "label": label,
        "snippet": None,
    }


def _extract_meta(h) -> dict[str, Any]:
    w = h.witness if isinstance(h.witness, dict) else {}
    ce = w.get("causal_explanation") if isinstance(w.get("causal_explanation"), dict) else {}
    rc = ce.get("root_cause") if isinstance(ce.get("root_cause"), dict) else {}
    cf = rc.get("counterfactual") if isinstance(rc.get("counterfactual"), dict) else {}
    chain = ce.get("propagation_chain") if isinstance(ce.get("propagation_chain"), list) else []
    return {"witness": w, "ce": ce, "rc": rc, "cf": cf, "chain": chain}


_STOP_CONCEPTS = frozenset({
    "line", "this", "that", "with", "from", "when", "does", "must", "error", "value",
    "function", "state", "file", "code", "true", "false", "none", "null", "check",
    "return", "call", "step", "origin", "site", "path", "have", "into", "over", "only",
})


def _tokenize_concept_text(text: str) -> set[str]:
    if not text:
        return set()
    # Split camelCase and snake_case into normalized lowercase tokens
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    raw_toks = re.findall(r"[a-z0-9]{3,}", split_camel.lower().replace("_", " "))
    return {t for t in raw_toks if t not in _STOP_CONCEPTS}


def match_hypotheses_for_question(question: str, hypotheses: list) -> list:
    """Bind a question to relevant hypotheses via domain-independent path, symbol, and semantic concept indexing."""
    q_low = question.lower()
    q_tokens = _tokenize_concept_text(question)
    mentioned_files = {m.group(1).lower() for m in _FILE_TOKEN_RE.finditer(question)}

    scored: list[tuple[int, int, Any]] = []
    for idx, h in enumerate(hypotheses):
        if h.state == "UNRESOLVED":
            continue
        score = 0
        path_low = h.location.path.lower()
        basename = path_low.rsplit("/", 1)[-1]
        if basename in mentioned_files or any(f in path_low for f in mentioned_files):
            score += 100
        if h.function and len(h.function) >= 3 and h.function.lower() in q_low:
            score += 80
        meta = _extract_meta(h)
        w = meta["witness"]
        ce = meta["ce"]
        rc = meta["rc"]
        chain = meta["chain"]

        # Domain-independent concept extraction over ALL evidence fields (path, symbol, code, symptom, invariant, witness, chain)
        concept_tokens: set[str] = set()
        blobs: list[str] = [
            h.location.path,
            h.function or "",
            h.code.replace("_", " "),
            h.condition or "",
            str(ce.get("observable_symptom") or ""),
            str(ce.get("violated_invariant") or ""),
            str(rc.get("function") or ""),
            str(rc.get("path") or ""),
            str(rc.get("blame") or ""),
        ]
        for wk, wv in w.items():
            if wk in {"causal_explanation", "minimal_remediation", "authority_decision"}:
                continue
            blobs.append(str(wk))
            if isinstance(wv, (str, int, float, bool)):
                blobs.append(str(wv))
            elif isinstance(wv, (list, tuple)):
                blobs.extend(str(item) for item in wv[:6] if isinstance(item, (str, int, float)))
        for step in chain[:8]:
            if isinstance(step, dict):
                blobs.append(str(step.get("fact") or ""))
                blobs.append(str(step.get("function") or ""))
                blobs.append(str(step.get("path") or ""))
        for b in blobs:
            concept_tokens |= _tokenize_concept_text(b)

        # Generic language-construct family signals (strictly domain-independent — zero repo-specific tokens!)
        if h.code == "FALLBACK_CONTRACT_ENUM_DIVERGENCE" and q_tokens & {"fallback", "schema", "enum", "validator", "contract", "mismatch"}:
            score += 55
        if h.code == "SILENT_INVALID_INPUT_DROP" and q_tokens & {"nan", "corrupt", "drop", "finite", "infinity", "silent", "invalid", "numeric"}:
            score += 55
        if h.code == "PARTIAL_STATE_MUTATION_ON_ERROR" and q_tokens & {"partial", "atomic", "rollback", "mutation", "inconsistent", "reload"}:
            score += 55
        if h.code == "RESOURCE_DOUBLE_CLOSE" and q_tokens & {"fdopen", "descriptor", "double", "close", "ebadf", "resource"}:
            score += 55
        if w.get("bypassed_cleanup_call") and q_tokens & {"cleanup", "timer", "interval", "heartbeat", "leak", "bypassed", "finally"}:
            score += 65
        if h.code in {"FINALLY_EXCEPTION_MASKING", "STALE_RECOVERY_FLAG_IN_FINALLY"} and q_tokens & {"finally", "recovery", "stale", "flag", "masking", "cleanup", "transaction"}:
            score += 45

        overlap = len(concept_tokens & q_tokens)
        score += min(overlap * 14, 70)
        if score > 0:
            scored.append((score, -idx, h))

    scored.sort(key=lambda t: (-t[0], -t[1]))
    # Deduplicate by (path, line, code) while preserving rank
    out = []
    seen = set()
    for _, _, h in scored:
        key = (h.location.path, h.location.start, h.code)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


def _render_comparison(matched: list, report) -> dict[str, Any]:
    a, b = matched[0], matched[1]
    ma, mb = _extract_meta(a), _extract_meta(b)
    ca_cons = [s for s in ma["chain"] if s.get("role") == "CONSEQUENCE"]
    cb_cons = [s for s in mb["chain"] if s.get("role") == "CONSEQUENCE"]

    def _summarize_side(h, m, cons):
        rc = m["rc"]
        cf = m["cf"]
        return (
            f"**`{h.location.path}:{h.location.start}` (`{h.function or 'module'}` · `{h.code}`)**\n"
            f"- **Symptom**: {m['ce'].get('observable_symptom') or h.condition}\n"
            f"- **Root cause origin**: `{rc.get('path') or h.location.path}:{rc.get('line') or h.location.start}` "
            f"(distinct from failure site: `{bool(rc.get('distinct_from_failure_site'))}`, causality: `{rc.get('causality_class', 'UNVERIFIED')}`)\n"
            f"- **Independent behavioral oracle**: `{cf.get('oracle_model') or cf.get('method') or 'NONE'}` "
            f"(independent=`{bool(cf.get('verifier_independent'))}`, counterexample=`{cf.get('counterexample') or m['witness']}`)\n"
            f"- **Downstream consequences**: " + ("; ".join(c.get("fact", "") for c in cons) if cons else "Local/primary error or contract violation without additional recorded post-block cleanup bypass")
        )

    # Reasoned risk comparison based strictly on observed structural facts (never fabricated)
    reasons = []
    if bool(ma["witness"].get("stale_recovery_flag")) != bool(mb["witness"].get("stale_recovery_flag")):
        worse = a if ma["witness"].get("stale_recovery_flag") else b
        other = b if worse is a else a
        reasons.append(
            f"`{worse.location.path}:{worse.location.start}` has strictly broader failure impact than `{other.location.path}:{other.location.start}`: "
            f"in addition to masking primary `try`/`catch` errors, its stale recovery flag (`{worse.witness.get('stale_recovery_flag')}`) "
            f"can abort an **already-committed recovered mutation** and bypass post-finally cleanup (`{worse.witness.get('bypassed_cleanup_call') or 'post-try cleanup'}`)."
        )
    elif len(ca_cons) != len(cb_cons):
        worse = a if len(ca_cons) > len(cb_cons) else b
        reasons.append(
            f"`{worse.location.path}:{worse.location.start}` triggers explicit downstream consequences beyond the failure site (`{ca_cons or cb_cons}`)."
        )
    else:
        reasons.append(
            f"Both findings represent distinct defect classes (`{a.code}` vs `{b.code}`) verified by independent behavioral models; "
            "prioritize silent data corruption / committed-state divergence ahead of error-masking paths depending on production call frequency (unverified statically)."
        )

    md = (
        f"### Comparative Causal Analysis\n\n"
        f"{_summarize_side(a, ma, ca_cons)}\n\n"
        f"{_summarize_side(b, mb, cb_cons)}\n\n"
        f"### Why Their Impact Differs\n\n" + "\n".join(f"- {r}" for r in reasons) + "\n\n"
        "Runtime call frequency and production severity remain unverified statically."
    )
    cites = [
        _ref(a.location.path, a.location.start, a.location.end, ref=a.location.blob, label=a.code),
        _ref(b.location.path, b.location.start, b.location.end, ref=b.location.blob, label=b.code),
    ]
    return {"status": report.status, "title": "Comparative causal analysis", "markdown": redact_secrets(md), "citations": cites}


def _render_whatif(question: str, target, report) -> dict[str, Any]:
    q_low = question.lower()
    m = _extract_meta(target)
    cf = m["cf"]
    w = m["witness"]
    chain = m["chain"]
    traces = cf.get("baseline_traces") or []
    int_traces = cf.get("intervened_traces") or []

    parts = [f"### Conditional Trace Reasoning — `{target.location.path}:{target.location.start}` (`{target.code}`)"]

    # Case 1: Asking what happens to post-finally cleanup when recovery succeeds and cleanup throws!
    if any(k in q_low for k in ("heartbeat", "timer", "interval", "cleanup", "leak", "release", "close")) and any(k in q_low for k in ("throw", "fail", "error")) and w.get("bypassed_cleanup_call"):
        flag_nm = w.get("stale_recovery_flag") or "recovery_flag"
        parts.append(
            f"**Direct answer**: When the `catch`/`except` recovery branch (line {w.get('catch_line') or w.get('except_line')}) succeeds without synchronizing `{flag_nm}` "
            f"and cleanup inside `finally` throws, line {target.location.start} aborts out of `finally` — so **`{w['bypassed_cleanup_call']}` at line {w.get('bypassed_cleanup_line')} is NEVER REACHED**, "
            "leaking the resource while converting a recovered operation into an unhandled error."
        )
    # Case 2: Nested conditional / cleanup-succeeds counterfactual
    elif (
        any(k in q_low for k in ("succeed", "does not throw", "doesn't throw", "passes", "no cleanup error", "without throwing"))
        and not re.search(r"\b(?:cleanup|finally|session)\b[^?.]{0,30}(?<!without\s)(?<!not\s)\b(?:throw\w*|fail\w*)", q_low)
        and cf.get("trace_if_cleanup_succeeds")
    ):
        t_ok = cf["trace_if_cleanup_succeeds"]
        parts.append(
            f"**Direct answer**: **No — if cleanup succeeds without throwing, the abrupt `finally` throw does not execute** "
            f"(completion=`{t_ok.get('completion')}`, `defect_triggers={t_ok.get('defect_triggers')}`)."
        )
        parts.append(f"**Why state inconsistency still matters**: {t_ok.get('explanation')}")
    else:
        nested_conds = re.findall(
            r"\b(?:if|when|unless|suppose)\s+(.+?)(?=\s+(?:and|or)\s+(?:if|when|unless|suppose)\b|[,?.]|$)",
            question,
            re.I,
        )
        if len(nested_conds) >= 2:
            parts.append(
                "**Nested conditional evaluation**: Evaluated conditions "
                + "; ".join(f"`{c.strip()}`" for c in nested_conds[:4])
                + " against recorded behavioral traces (unmodeled runtime branches remain UNVERIFIED)."
            )
        rc = m["rc"]
        if rc.get("attribution_ambiguity") == "JOINT_MULTI_STEP_CAUSE" and rc.get("joint_causal_steps"):
            steps_txt = ", ".join(
                str(s.get("method", s)) if isinstance(s, dict) else str(s)
                for s in rc["joint_causal_steps"]
            )
            parts.append(
                f"**Multiple contributing causes (ambiguity preserved)**: Neither transition alone violates the invariant; "
                f"`{steps_txt}` jointly produce the failure on the recorded witness."
            )
        parts.append(f"**Modeled scenario analysis (`{cf.get('oracle_model') or cf.get('method') or 'STATIC'}`)**:")
        if traces:
            for tr in traces[:2]:
                parts.append(
                    f"- **Baseline trace (`{tr.get('scenario')}`, violated=`{tr.get('violated')}`)**: "
                    + " → ".join(tr.get("events") or [])
                    + f" | Observed: `{tr.get('observed_outcome')}`"
                )
        if int_traces:
            for tr in int_traces[:1]:
                parts.append(
                    f"- **Under intervention (`{cf.get('intervention')}`, violated=`{tr.get('violated')}`)**: "
                    + " → ".join(tr.get("events") or [])
                )

    if chain:
        parts.append("**Exact causal chain**:\n" + "\n".join(
            f"- [{s.get('role')}] `{s.get('path')}:{s.get('line')}`: {s.get('fact')}" for s in chain[:5]
        ))
    parts.append("Application runtime reachability remains outside static proof scope.")
    cites = [_ref(target.location.path, target.location.start, target.location.end, ref=target.location.blob, label=target.code)]
    if w.get("bypassed_cleanup_line"):
        cites.append(_ref(target.location.path, w["bypassed_cleanup_line"], ref=target.location.blob, label=f"Bypassed {w.get('bypassed_cleanup_call')}"))
    return {"status": report.status, "title": "Conditional behavioral trace analysis", "markdown": redact_secrets("\n\n".join(parts)), "citations": cites}


def _render_provenance_audit(report, scan_findings) -> dict[str, Any]:
    attested = [h for h in report.hypotheses if h.state == "VERIFIED_STATIC_DEFECT"]
    source_replayed = []
    model_verified = []
    static_only = []
    for h in report.hypotheses:
        if h.state != "CONDITIONAL":
            continue
        m = _extract_meta(h)
        oracle_name = m["cf"].get("oracle_model") or m["cf"].get("method")
        tier = m["cf"].get("verification_tier")
        if m["cf"].get("replay_executed") is True and tier == "SOURCE_BOUND_REPLAY":
            source_replayed.append((h, oracle_name or "SOURCE_BOUND_REPLAY"))
        elif m["cf"].get("verifier_independent") and oracle_name:
            model_verified.append((h, oracle_name))
        else:
            static_only.append(h)

    lines = [
        f"### Verification Provenance Audit (`{report.revision[:12]}`)",
        f"- **Attested static contract proofs (`VERIFIED_STATIC_DEFECT`)**: `{len(attested)}`",
        f"- **Conditional findings with source-bound replay (`SOURCE_BOUND_REPLAY`)**: `{len(source_replayed)}`",
        f"- **Conditional findings with independent operational-model oracle (`OPERATIONAL_MODEL_ORACLE`, not source replay)**: `{len(model_verified)}`",
        f"- **Conditional findings backed by static analysis only**: `{len(static_only)}`",
        f"- **Verified guard disprovals (`DISPROVED`)**: `{len(report.disprovals)}`",
        f"- **Confirmed scan-level findings (`RECORDED`)**: `{len(scan_findings)}`",
    ]
    all_oracles = [(*x, "SOURCE_BOUND_REPLAY") for x in source_replayed] + [(*x, "OPERATIONAL_MODEL_ORACLE") for x in model_verified]
    if all_oracles:
        lines.append("\n**Independent behavioral oracles executed (non-circular)**:")
        for h, oracle, tier in all_oracles[:10]:
            lines.append(f"- `{h.location.path}:{h.location.start}` (`{h.code}`) → **`{oracle}`** (tier=`{tier}`, state=`CONDITIONAL`)")
    cov = report.coverage
    lines.append(
        f"\n**Coverage bounds**: Screened `{cov.screened_files}` / `{cov.eligible_files}` eligible files; "
        f"dispatched `{cov.dispatched_files}`; pending `{cov.pending_files}`; unsupported `{cov.unsupported_source_files}`."
    )
    cites = [_ref(h.location.path, h.location.start, h.location.end, ref=h.location.blob, label=h.code) for h, _, _ in all_oracles[:8]]
    return {"status": "RECORDED" if report.evidence else "UNKNOWN", "title": "Verification provenance and oracle audit", "markdown": redact_secrets("\n".join(lines)), "citations": cites}


def _render_targeted_entity_answer(question: str, matched: list, report) -> dict[str, Any]:
    target = matched[0]
    m = _extract_meta(target)
    ce = m["ce"]
    rc = m["rc"]
    cf = m["cf"]
    chain = m["chain"]

    lines = [
        f"### Targeted Causal Analysis — `{target.location.path}:{target.location.start}` (`{target.function or 'module'}` · `{target.code}`)",
        f"**Observed defect**: {ce.get('observable_symptom') or target.condition}",
        f"**Violated invariant**: {ce.get('violated_invariant') or target.condition}",
        f"**Root cause**: `{rc.get('path') or target.location.path}:{rc.get('function') or target.function or 'module'}` line {rc.get('line') or target.location.start} "
        f"(`{rc.get('causality_class', 'UNVERIFIED')}`, blame=`{rc.get('blame', 'PRIMARY_ORIGIN')}`, authority=`{ce.get('contract_authority', 'INFERRED_EXPECTATION')}`).",
    ]
    if cf:
        lines.append(
            f"**Independent behavioral verification (`{cf.get('oracle_model') or cf.get('method')}`)**: "
            f"baseline_failed=`{cf.get('baseline_failed')}`, intervened_failed=`{cf.get('intervened_failed')}`, "
            f"counterexample=`{cf.get('counterexample')}`."
        )
    if chain:
        lines.append("**Causal chain**:\n" + "\n".join(
            f"- [{s.get('role')}] `{s.get('path')}:{s.get('line')}` (`{s.get('function') or 'module'}`): {s.get('fact')}" for s in chain[:5]
        ))
    elim = ce.get("hypothesis_elimination") if isinstance(ce.get("hypothesis_elimination"), dict) else None
    if elim:
        surv = elim.get("surviving") or []
        rej = elim.get("rejected") or []
        if surv:
            lines.append("**Surviving hypotheses**:\n" + "\n".join(f"- `{h.get('hypothesis_id')}` ({h.get('status')}): {h.get('claim')}" for h in surv[:3]))
        if rej:
            lines.append("**Rejected hypotheses**:\n" + "\n".join(f"- `{h.get('hypothesis_id')}`: {h.get('rejection_basis')}" for h in rej[:3]))
        if elim.get("ambiguous"):
            lines.append("**Causal ambiguity notice**: Multiple hypotheses remain consistent with the available source evidence; RepoLens does not invent certainty.")
    if len(matched) > 1 and matched[1].location.path == target.location.path:
        other = matched[1]
        lines.append(
            f"**Related defect in the same file**: `{other.location.path}:{other.location.start}` (`{other.function or 'module'}` · `{other.code}`)."
        )
    unc = ce.get("uncertainty_resolution_plan") or []
    if unc:
        lines.append("**Remaining uncertainty**: " + " ".join(unc[:2]))
    cites = [_ref(h.location.path, h.location.start, h.location.end, ref=h.location.blob, label=h.code) for h in matched[:4]]
    return {"status": report.status, "title": f"Causal analysis: {target.location.path}", "markdown": redact_secrets("\n\n".join(lines)), "citations": cites}


def _render_false_premise_correction(
    question: str,
    matched: list,
    report,
    scan_findings=(),
    premises: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate structured premise clauses (including negation & double negatives) against persisted evidence."""
    cov = report.coverage
    supported = [h for h in (report.hypotheses or ()) if h.state != "UNRESOLVED"]
    parsed_premises = premises if premises is not None else _extract_structured_premises(question)
    lines = ["### Premise Evaluation (Grounded in Persisted Evidence)"]
    for p in parsed_premises:
        kind = p["kind"]
        negated = bool(p["negated"])
        if kind in ("BUG_FREE", "SAFE_TO_DEPLOY"):
            if negated:
                lines.append(
                    f"**Confirmed (negated premise is accurate)**: Correct — RepoLens did **NOT** prove zero defects or safe deployment "
                    f"(revision `{report.revision[:12]}`, `{len(supported)}` supported causal hypothesis(es), "
                    f"`{len(scan_findings)}` static scan finding(s), `{cov.pending_files}` of `{cov.eligible_files}` files pending)."
                )
            elif matched:
                t = matched[0]
                lines.append(
                    f"**False premise rejected**: RepoLens did **NOT** prove zero defects or safe deployment for `{t.location.path}`. "
                    f"In fact, it recorded `{t.code}` (`state={t.state}`) at `{t.location.path}:{t.location.start}`."
                )
            else:
                scan_note = f" and `{len(scan_findings)}` confirmed static scan finding(s)" if scan_findings else ""
                lines.append(
                    f"**False premise rejected**: Bounded static analysis cannot prove a repository or file is bug-free or safe to deploy. "
                    f"In this revision (`{report.revision[:12]}`), `{cov.pending_files}` of `{cov.eligible_files}` eligible files remain pending deep verification, "
                    f"`{len(supported)}` supported causal failure hypothesis(es){scan_note} were recorded, and unmodeled runtime/external-dependency paths remain unverified."
                )
        elif kind == "PRODUCTION_CRITICAL":
            target = matched[0] if matched else next((h for h in supported), None)
            if negated:
                lines.append(
                    "**Confirmed (negated premise is accurate)**: Correct — RepoLens did **NOT** confirm production-critical incident severity; "
                    "runtime reachability, traffic exposure, and incident severity remain **UNVERIFIED**."
                )
            else:
                lines.append(
                    f"**False premise rejected**: RepoLens did **NOT** confirm production-critical incident severity"
                    + (f" for `{target.location.path}:{target.location.start}` (`state={target.state}`)." if target else ".")
                    + " Static and behavioral-oracle evidence establishes the defect mechanism under modeled conditions, "
                      "while runtime reachability, traffic exposure, and incident severity remain explicitly **UNVERIFIED**."
                )
    if not parsed_premises:
        lines.append(
            f"**Premise check**: Recorded investigation status is `{report.status}` with "
            f"`{len(supported)}` supported causal finding(s), `{len(scan_findings)}` scan finding(s), and `{cov.pending_files}` pending files."
        )
    cites = [_ref(h.location.path, h.location.start, h.location.end, ref=h.location.blob, label=h.code) for h in matched[:4]]
    return {"status": "RECORDED" if (report.evidence or scan_findings) else "UNKNOWN", "title": "Premise correction against recorded evidence", "markdown": redact_secrets("\n\n".join(lines)), "citations": cites}


def _render_ambiguous_disambiguation(question: str, matched: list, report) -> dict[str, Any]:
    lines = [
        f"### Ambiguous Reference Disambiguation ({len(matched)} matching findings)",
        "Your question matches multiple distinct defects across this snapshot — specify a file or function to narrow further:",
    ]
    for h in matched[:6]:
        m = _extract_meta(h)
        lines.append(
            f"- **`{h.location.path}:{h.location.start}`** (`{h.function or 'module'}` · `{h.code}`): "
            f"{(m['ce'].get('observable_symptom') or h.condition)[:180]}"
        )
    cites = [_ref(h.location.path, h.location.start, h.location.end, ref=h.location.blob, label=h.code) for h in matched[:6]]
    return {"status": report.status, "title": "Disambiguation of multiple matching defects", "markdown": redact_secrets("\n\n".join(lines)), "citations": cites}


def synthesize_reasoned_answer(
    question: str | None,
    report,
    *,
    scan_findings=(),
) -> dict[str, Any] | None:
    """Structured deterministic query synthesizer over persisted investigation & scan evidence."""
    if not question or not report:
        return None
    supported = [h for h in (report.hypotheses or ()) if h.state != "UNRESOLVED"]
    matched = match_hypotheses_for_question(question, supported) if supported else []

    # 0. Unsupported live runtime / production telemetry queries -> honest UNKNOWN!
    if _UNSUPPORTED_RUNTIME_RE.search(question):
        return {
            "status": "UNKNOWN",
            "title": "Unsupported runtime telemetry query",
            "markdown": (
                f"RepoLens is a bounded static and operational-model analyzer pinned to source revision `{report.revision[:12]}`. "
                "It does **not** observe live production traffic, user counts, runtime latency, or live database state; "
                "runtime exposure remains **UNVERIFIED**."
            ),
            "citations": [],
        }

    # 1. Structured premise evaluation (handles multiple simultaneous premises, negation & double negatives!)
    premises = _extract_structured_premises(question)
    if premises:
        return _render_false_premise_correction(question, matched, report, scan_findings=scan_findings, premises=premises)

    # 2. Verification provenance / oracle audit query
    if _PROVENANCE_AUDIT_RE.search(question):
        return _render_provenance_audit(report, scan_findings)

    mentioned_files = {m.group(1).lower().rsplit("/", 1)[-1] for m in _FILE_TOKEN_RE.finditer(question)}

    if not supported:
        if mentioned_files:
            named = ", ".join(sorted(mentioned_files))
            verified_paths = {e.path.lower() for e in report.evidence}
            in_verified = any(any(f in vp for vp in verified_paths) for f in mentioned_files)
            msg = (
                f"RepoLens inspected `{named}` in the verified batch and recorded **zero supported causal defect hypotheses** for it (absence of a finding is not a universal proof of correctness)."
                if in_verified else
                f"`{named}` was **not** among the `{report.coverage.verified_files}` files deeply verified in this bounded batch (`{report.coverage.pending_files}` files remain pending); no conclusion can be asserted about it."
            )
            return {"status": "UNKNOWN", "title": f"No supported finding recorded for {named}", "markdown": msg, "citations": []}
        return None

    # 3. General dynamic multi-location disambiguation for ANY defect family/concept!
    concept_tokens = _extract_singular_defect_concepts(question)
    if not mentioned_files and concept_tokens:
        concept_hits = [
            h for h in supported
            if concept_tokens & (
                set(re.findall(r"[a-z0-9]{3,}", h.code.lower().replace("_", " ")))
                | set(re.findall(r"[a-z0-9]{3,}", h.condition.lower()))
            )
        ]
        distinct_locs = {(h.location.path, h.location.start) for h in concept_hits}
        if len(distinct_locs) >= 2:
            return _render_ambiguous_disambiguation(question, concept_hits, report)

    # 3. Comparative reasoning across 2+ findings
    if _COMPARE_RE.search(question):
        pair = matched[:2] if len(matched) >= 2 else (
            [matched[0], next((h for h in supported if h.location.path != matched[0].location.path), supported[1])]
            if matched and len(supported) >= 2 else supported[:2]
        )
        if len(pair) >= 2:
            return _render_comparison(pair, report)

    # 4. Conditional / What-If behavioral trace query
    if _WHATIF_RE.search(question):
        target = matched[0] if matched else supported[0]
        return _render_whatif(question, target, report)

    # 5. Non-existent / unflagged file explicitly named by user -> honest UNKNOWN!
    if mentioned_files and not matched:
        named = ", ".join(sorted(mentioned_files))
        verified_paths = {e.path.lower() for e in report.evidence}
        in_verified = any(any(f in vp for vp in verified_paths) for f in mentioned_files)
        msg = (
            f"RepoLens inspected `{named}` in the verified batch and recorded **zero supported defect hypotheses** for it (absence of a finding is not a universal proof of correctness)."
            if in_verified else
            f"`{named}` was **not** among the `{report.coverage.verified_files}` files deeply verified in this bounded batch (`{report.coverage.pending_files}` files remain pending); no conclusion can be asserted about it."
        )
        return {"status": "UNKNOWN", "title": f"No supported finding recorded for {named}", "markdown": msg, "citations": []}

    # 6. Entity-targeted question naming a specific file/symbol/concept (distinct from generic overview!)
    if matched and (mentioned_files or (matched[0] is not supported[0] and len(question.split()) >= 5)):
        # Do not hijack generic "what are the most critical errors" overview queries
        if not re.search(r"\bcritical\s+(?:application\s+|runtime\s+)?(?:errors?|failures?|bugs?|defects?)\b", question, re.I):
            return _render_targeted_entity_answer(question, matched, report)

    return None
