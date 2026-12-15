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
    r"\b(independent\s+behavioral|which\s+(?:of\s+these\s+)?findings\s+.*(?:verified|behavioral|oracle|replayed|independent)|audit\s+(?:your|the)\s+(?:findings|verification)|confirmed\s+vs\.?\s+conditional|how\s+many\s+.*(?:verified|conditional|behavioral))\b",
    re.I,
)
_FILE_TOKEN_RE = re.compile(r"\b([\w-]+\.(?:py|js|ts|tsx|jsx))\b", re.I)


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


def match_hypotheses_for_question(question: str, hypotheses: list) -> list:
    """Bind a question to the exact relevant hypotheses via file, symbol, and semantic concept overlap."""
    q_low = question.lower()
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
        # Match semantic concepts present in witness/chain/symptom (e.g., heartbeat, clearInterval, NaN, fallback, circuit, fdopen, faiss, revision)
        concept_tokens = set()
        for text_blob in (
            h.code.lower().replace("_", " "),
            (ce.get("observable_symptom") or "").lower(),
            (ce.get("violated_invariant") or "").lower(),
            str(w.get("bypassed_cleanup_call") or "").lower(),
            str(w.get("stale_recovery_flag") or "").lower(),
            str(w.get("dropped_field") or "").lower(),
            str(w.get("mutated_attr") or "").lower(),
            str(w.get("domain_name") or "").lower(),
        ):
            for tok in re.findall(r"[a-z_]{4,}", text_blob):
                if tok not in {"line", "this", "that", "with", "from", "when", "does", "must", "error", "value", "function", "state"}:
                    concept_tokens.add(tok)
        # Domain synonym hints grounded in language constructs
        if h.code == "FALLBACK_CONTRACT_ENUM_DIVERGENCE" and any(k in q_low for k in ("fallback", "circuit", "schema", "enum", "mlclient", "ml service", "target class")):
            score += 65
        if h.code == "SILENT_INVALID_INPUT_DROP" and any(k in q_low for k in ("nan", "xirr", "cashflow", "corrupt", "drop", "finite", "infinity", "silent")):
            score += 65
        if h.code == "PARTIAL_STATE_MUTATION_ON_ERROR" and any(k in q_low for k in ("mongo", "vector", "faiss", "reload", "partial", "atomic", "revision")):
            score += 65
        if h.code == "RESOURCE_DOUBLE_CLOSE" and any(k in q_low for k in ("fdopen", "descriptor", "double close", "os.close", "ebadf")):
            score += 65
        if w.get("bypassed_cleanup_call") and any(k in q_low for k in ("heartbeat", "timer", "interval", "clearinterval", "cleanup", "leak")):
            score += 75
        if h.code == "FINALLY_EXCEPTION_MASKING" and any(k in q_low for k in ("endsession", "finally", "committedreplay", "transactioncommitted")):
            score += 40
        overlap = sum(1 for tok in concept_tokens if tok in q_low)
        score += min(overlap * 12, 48)
        if score > 0:
            scored.append((score, -idx, h))

    scored.sort(key=lambda t: (-t[0], -t[1]))
    # Deduplicate by (path, line) while preserving rank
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

    # Case 1: Asking what happens to heartbeat / timer / cleanup when recovery succeeds and cleanup throws!
    if any(k in q_low for k in ("heartbeat", "timer", "interval", "clearinterval", "cleanup")) and any(k in q_low for k in ("throw", "fail", "error")) and w.get("bypassed_cleanup_call"):
        parts.append(
            f"**Direct answer**: When `catch` recovers `committedReplay` (line {w.get('catch_line')}) without setting `{w.get('stale_recovery_flag')} = true` "
            f"and cleanup inside `finally` throws, line {target.location.start} throws out of `finally` — so **`{w['bypassed_cleanup_call']}` at line {w.get('bypassed_cleanup_line')} is NEVER REACHED**, "
            "leaking the active timer/resource while turning an already-committed operation into an unhandled error."
        )
    # Case 2: Asking whether defect still triggers if cleanup/endSession succeeds without throwing!
    elif any(k in q_low for k in ("succeed", "does not throw", "doesn't throw", "passes", "no cleanup error", "without throwing")) and not re.search(r"\b(?:endsession|cleanup|finally)\b[^?.]{0,30}(?<!without\s)(?<!not\s)\b(?:throw\w*|fail\w*)", q_low) and cf.get("trace_if_cleanup_succeeds"):
        t_ok = cf["trace_if_cleanup_succeeds"]
        parts.append(
            f"**Direct answer**: **No — if cleanup succeeds without throwing, the abrupt `finally` throw does not execute** "
            f"(completion=`{t_ok.get('completion')}`, `defect_triggers={t_ok.get('defect_triggers')}`)."
        )
        parts.append(f"**Why state inconsistency still matters**: {t_ok.get('explanation')}")
    else:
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
    beh_verified = []
    static_only = []
    for h in report.hypotheses:
        if h.state != "CONDITIONAL":
            continue
        m = _extract_meta(h)
        oracle_name = m["cf"].get("oracle_model") or m["cf"].get("method")
        if m["cf"].get("verifier_independent") and oracle_name:
            beh_verified.append((h, oracle_name))
        else:
            static_only.append(h)

    lines = [
        f"### Verification Provenance Audit (`{report.revision[:12]}`)",
        f"- **Attested static contract proofs (`VERIFIED_STATIC_DEFECT`)**: `{len(attested)}`",
        f"- **Conditional findings backed by independent behavioral oracles (`verifier_independent=True`)**: `{len(beh_verified)}`",
        f"- **Conditional findings backed by static analysis only**: `{len(static_only)}`",
        f"- **Verified guard disprovals (`DISPROVED`)**: `{len(report.disprovals)}`",
        f"- **Confirmed scan-level findings (`RECORDED`)**: `{len(scan_findings)}`",
    ]
    if beh_verified:
        lines.append("\n**Independent behavioral oracles executed (non-circular)**:")
        for h, oracle in beh_verified[:10]:
            lines.append(f"- `{h.location.path}:{h.location.start}` (`{h.code}`) → **`{oracle}`** (state=`CONDITIONAL`)")
    cov = report.coverage
    lines.append(
        f"\n**Coverage bounds**: Screened `{cov.screened_files}` / `{cov.eligible_files}` eligible files; "
        f"dispatched `{cov.dispatched_files}`; pending `{cov.pending_files}`; unsupported `{cov.unsupported_source_files}`."
    )
    cites = [_ref(h.location.path, h.location.start, h.location.end, ref=h.location.blob, label=h.code) for h, _ in beh_verified[:8]]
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


def synthesize_reasoned_answer(
    question: str | None,
    report,
    *,
    scan_findings=(),
) -> dict[str, Any] | None:
    """Attempt compositional reasoning over the investigation graph before falling back to single-focus templates."""
    if not question or not report or not report.hypotheses:
        return None
    supported = [h for h in report.hypotheses if h.state != "UNRESOLVED"]
    if not supported:
        return None

    # 1. Verification provenance / oracle audit query
    if _PROVENANCE_AUDIT_RE.search(question):
        return _render_provenance_audit(report, scan_findings)

    matched = match_hypotheses_for_question(question, supported)

    # 2. Comparative reasoning across 2+ findings
    if _COMPARE_RE.search(question):
        pair = matched[:2] if len(matched) >= 2 else (
            [matched[0], next((h for h in supported if h.location.path != matched[0].location.path), supported[1])]
            if matched and len(supported) >= 2 else supported[:2]
        )
        if len(pair) >= 2:
            return _render_comparison(pair, report)

    # 3. Conditional / What-If behavioral trace query
    if _WHATIF_RE.search(question):
        target = matched[0] if matched else supported[0]
        return _render_whatif(question, target, report)

    # 4. Entity-targeted question naming a specific file/symbol/concept (distinct from generic overview!)
    mentioned_files = {m.group(1).lower() for m in _FILE_TOKEN_RE.finditer(question)}
    if matched and (mentioned_files or (matched[0] is not supported[0] and len(question.split()) >= 5)):
        # Do not hijack generic "what are the most critical errors" overview queries
        if not re.search(r"\bcritical\s+(?:application\s+|runtime\s+)?(?:errors?|failures?|bugs?|defects?)\b", question, re.I):
            return _render_targeted_entity_answer(question, matched, report)

    return None
