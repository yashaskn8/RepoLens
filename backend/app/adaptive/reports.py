"""Validate sanitized adaptive reports at every persistence/replay boundary."""
from app.adaptive.core import (Fact, MAX_CAPTURE_BYTES, MAX_FACTS, REVISION,
                               VOCABULARY, FLOW_VOCABULARIES, VOCABULARIES,
                               SNAPSHOT_VOCABULARIES, fact_payload, file_counter, _check_hex, canonical, digest)

_REQUIRED = {"repository", "revision", "version", "proposal", "advisories", "facts",
             "coverage", "classification", "policy", "report_digest"}
_COUNTS = {"examined", "analyzed", "unavailable", "source_bytes"}
_STOP_REASONS = (None, "time_limit", "file_limit", "byte_limit", "fact_limit", "snapshot_unavailable", "semantic_limit")


def validate_report(report, *, repository=None, revision=None):
    """Check internal consistency; this is not authentication of a report writer."""
    if not isinstance(report, dict) or set(report) not in (_REQUIRED, _REQUIRED | {"vocabulary"}):
        raise ValueError("invalid adaptive report fields")
    if len(canonical(report)) > MAX_CAPTURE_BYTES:
        raise ValueError("capture byte budget exceeded")
    payload = {k: v for k, v in report.items() if k != "report_digest"}
    if (digest(payload) != report["report_digest"]
            or report["policy"] != "manifest-advisory/1"
            or report["classification"] != "ADVISORY_ONLY"):
        raise ValueError("adaptive report identity mismatch")
    _check_hex(report["repository"])
    if not isinstance(report["revision"], str) or not REVISION.fullmatch(report["revision"]):
        raise ValueError("invalid adaptive report revision")
    if ((repository is not None and report["repository"] != repository)
            or (revision is not None and report["revision"] != revision)):
        raise ValueError("adaptive report snapshot mismatch")
    version = report["version"]
    if version is not None and (type(version) is not int or not 1 <= version < 2**63):
        raise ValueError("invalid adaptive report version")
    proposal = report["proposal"]
    if proposal is not None:
        _check_hex(proposal)
        if version is None:
            raise ValueError("proposal without active version")
    vocabulary = report.get("vocabulary", VOCABULARY)
    if not isinstance(vocabulary, str) or vocabulary not in VOCABULARIES:
        raise ValueError("invalid adaptive report vocabulary")
    flow = vocabulary in FLOW_VOCABULARIES
    if ("vocabulary" in report) != flow:
        raise ValueError("noncanonical adaptive report vocabulary")
    data = report["facts"]
    if not isinstance(data, list) or len(data) > MAX_FACTS:
        raise ValueError("report fact budget exceeded")
    try:
        facts = [Fact(**item) for item in data]
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid adaptive report fact") from exc
    by_id = {fact.identity: fact for fact in facts}
    if (len(by_id) != len(facts) or any(f.repository != report["repository"]
            or f.revision != report["revision"] or f.vocabulary != vocabulary for f in facts)):
        raise ValueError("adaptive report fact identity mismatch")
    evidence = {}
    for item, fact in zip(data, facts):
        if canonical(item) != canonical(fact_payload(fact)):
            raise ValueError("noncanonical fact evidence")
        for path, source in ((fact.path_digest, fact.source_digest), *fact.dependencies):
            if path in evidence and evidence[path] != source:
                raise ValueError("conflicting source evidence")
            evidence[path] = source
    advisories = report["advisories"]
    if not isinstance(advisories, list) or len(advisories) > len(facts) or (advisories and proposal is None):
        raise ValueError("invalid adaptive advisories")
    seen = set()
    for entry in advisories:
        if not isinstance(entry, dict) or set(entry) != {"fact", "line", "status"}:
            raise ValueError("invalid advisory fields")
        _check_hex(entry["fact"])
        fact = by_id.get(entry["fact"])
        if (fact is None or entry["fact"] in seen or type(entry["line"]) is not int
                or entry["line"] != fact.line or entry["status"] != "ADVISORY_ONLY"
                or (flow and "unknown" in (fact.annotation, fact.returned))):
            raise ValueError("adaptive advisory evidence mismatch")
        seen.add(entry["fact"])
    coverage = report["coverage"]
    file_key = file_counter(vocabulary)
    counts = _COUNTS | {file_key} | ({"unsupported_functions", "unknown_facts"} if flow else set())
    if (not isinstance(coverage, dict) or set(coverage) != counts | {"stop_reason", "complete"}
            or any(type(coverage[key]) is not int or coverage[key] < 0 for key in counts)
            or type(coverage["complete"]) is not bool
            or coverage["stop_reason"] not in _STOP_REASONS):
        raise ValueError("invalid adaptive coverage")
    if (coverage[file_key] > 4096 or coverage["examined"] > min(64, coverage[file_key])
            or coverage["analyzed"] + coverage["unavailable"] > coverage["examined"]
            or coverage["source_bytes"] > 4 * 1024 * 1024
            or len(evidence) > coverage["analyzed"]
            or (facts and not coverage["source_bytes"])
            or (vocabulary in SNAPSHOT_VOCABULARIES and facts and not coverage["complete"])
            or (coverage["complete"] and (coverage["stop_reason"] is not None or coverage["unavailable"]
                    or coverage["analyzed"] != coverage[file_key]))
            or (flow and coverage["unknown_facts"] !=
                    sum("unknown" in (f.annotation, f.returned) for f in facts))):
        raise ValueError("adaptive coverage counters inconsistent")
    return facts
