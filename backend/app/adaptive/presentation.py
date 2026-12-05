"""Read-only scan-owner presentation of persisted adaptive evidence.

This projection is not a registry administration API and never confirms a finding.
Only structurally consistent, owner/revision-bound persisted data is presented.
"""
from app.adaptive.core import VOCABULARY, digest, file_counter
from app.adaptive.reports import validate_report


def adaptive_scan_view(envelope, *, owner_user_id, repository_url, revision, completed):
    unavailable = {"status": "unavailable", "classification": "ADVISORY_ONLY"}
    if not isinstance(envelope, dict):
        return unavailable
    status = envelope.get("status")
    if status in ("disabled", "unavailable"):
        return {"status": status, "classification": "ADVISORY_ONLY"}
    if (status != "completed" or not completed or not owner_user_id or not revision
            or envelope.get("classification") != "ADVISORY_ONLY"
            or envelope.get("policy") != "scan-advisory/1"
            or envelope.get("owner") != digest(["scan-owner/1", owner_user_id])):
        return unavailable
    try:
        report = envelope["report"]
        facts = validate_report(report, repository=digest(repository_url), revision=revision)
        coverage = report["coverage"]
        vocabulary = report.get("vocabulary", VOCABULARY)
        by_id = {fact.identity: fact for fact in facts}
        advisories = []
        for advisory in report["advisories"]:
            fact = by_id[advisory["fact"]]
            advisories.append({"fact": fact.identity, "path_digest": fact.path_digest,
                "line": fact.line, "declared_type": fact.annotation, "returned_type": fact.returned,
                "supporting_files": len(fact.dependencies)})
        view = {
            "status": "completed", "classification": "ADVISORY_ONLY",
            "version": report["version"], "vocabulary": vocabulary,
            "report_digest": report["report_digest"], "active": report["proposal"] is not None,
            "facts": len(facts), "advisories": advisories,
            "coverage": {"admitted_files": coverage[file_counter(vocabulary)],
                "analyzed": coverage["analyzed"], "unavailable": coverage["unavailable"],
                "complete": coverage["complete"], "unknown_facts": coverage.get("unknown_facts"),
                "unsupported_functions": coverage.get("unsupported_functions"),
                "stop_reason": coverage["stop_reason"]},
        }
        if "portfolio" in envelope:
            from app.adaptive.portfolio import validate_portfolio
            reports = validate_portfolio(envelope["portfolio"], primary=report)
            view["additional_profiles"] = [adaptive_scan_view(
                {**{k: v for k, v in envelope.items() if k != "portfolio"}, "report": component},
                owner_user_id=owner_user_id, repository_url=repository_url,
                revision=revision, completed=completed) for component in reports[1:]]
        return view
    except (ValueError, KeyError, TypeError, OverflowError):
        return unavailable
