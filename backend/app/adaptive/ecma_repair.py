"""Narrow ECMAScript contract repair hypotheses; no runtime execution or writes."""
import difflib
import hashlib
import re

from app.adaptive.core import JS_VOCABULARY, TS_VOCABULARY, MAX_SOURCE, digest, extract_facts
from app.adaptive.ecmascript import JSDOC, _named, _raw
from app.adaptive.remediation import _authorize
from app.ingestion.parser import parse_syntax_tree

_TYPES = {"number", "string", "boolean", "null", "undefined"}
_NAME = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]*")


def _contract_span(source, fact):
    """Find precisely one supported top-level direct return contract."""
    js = fact.vocabulary == JS_VOCABULARY
    root = parse_syntax_tree("javascript" if js else "typescript", source)
    if root is None or root.has_error:
        raise ValueError("repair syntax unavailable")
    candidates = []
    names = set()
    previous = None
    for outer in root.named_children:
        if outer.type == "comment":
            previous = outer
            continue
        fn = outer.child_by_field_name("declaration") if outer.type == "export_statement" else outer
        if (fn is None or fn.type != "function_declaration"
                or any(child.type in {"async", "*", "type_parameters"} for child in fn.children)
                or (outer.type == "export_statement" and not re.fullmatch(rb"export\s+", source[outer.start_byte:fn.start_byte]))):
            raise ValueError("unsupported module initialization")
        name = fn.child_by_field_name("name")
        if name is None or not _NAME.fullmatch(_raw(source, name)) or _raw(source, name) in names:
            raise ValueError("ambiguous function declaration")
        names.add(_raw(source, name))
        params = fn.child_by_field_name("parameters")
        body = fn.child_by_field_name("body")
        statements = _named(body) if body is not None else []
        if (params is not None and not _named(params) and len(statements) == 1
                and statements[0].type == "return_statement"
                and statements[0].start_point[0] + 1 == fact.line):
            values = _named(statements[0])
            if len(values) == 1 and values[0].type in {"number", "string", "true", "false", "null"}:
                if js:
                    if previous is not None and previous.type == "comment" and not source[previous.end_byte:outer.start_byte].strip():
                        match = JSDOC.fullmatch(_raw(source, previous))
                        if match and match.group(1).decode("ascii") == fact.annotation:
                            candidates.append((previous.start_byte + match.start(1), previous.start_byte + match.end(1)))
                else:
                    annotation = fn.child_by_field_name("return_type")
                    if annotation is not None:
                        match = re.fullmatch(rb":\s*(" + fact.annotation.encode("ascii") + rb")\s*", _raw(source, annotation))
                        if match:
                            candidates.append((annotation.start_byte + match.start(1), annotation.start_byte + match.end(1)))
        previous = outer
    if len(candidates) != 1:
        raise ValueError("repair requires one direct literal return")
    return candidates[0]


def build_ecma_contract_candidate(source, fact, intended_type):
    if (not isinstance(source, bytes) or len(source) > MAX_SOURCE
            or fact.vocabulary not in {JS_VOCABULARY, TS_VOCABULARY} or fact.dependencies
            or fact.annotation not in _TYPES | {"void"} or fact.returned not in _TYPES
            or fact.annotation == fact.returned or intended_type != fact.returned
            or hashlib.sha256(source).hexdigest() != fact.source_digest):
        raise ValueError("unsupported or changed repair evidence")
    text = source.decode("utf-8")
    if "\r" in text or "\x00" in text or not text.endswith("\n"):
        raise ValueError("unsupported source encoding or line endings")
    before = extract_facts(source, repository=fact.repository, revision=fact.revision,
        path_digest=fact.path_digest, expected_digest=fact.source_digest, vocabulary=fact.vocabulary)
    if fact not in before:
        raise ValueError("repair fact not reproducible")
    start, end = _contract_span(source, fact)
    changed = source[:start] + intended_type.encode("ascii") + source[end:]
    if len(changed) > MAX_SOURCE:
        raise ValueError("repair source budget exceeded")
    after_digest = hashlib.sha256(changed).hexdigest()
    after = extract_facts(changed, repository=fact.repository, revision=fact.revision,
        path_digest=fact.path_digest, expected_digest=after_digest, vocabulary=fact.vocabulary)
    # The edit replaces only the attested contract token. Verify all observed
    # return facts remain identical except for the selected annotation.
    def shape(f):
        return (f.line, f.annotation, f.returned, f.function)
    expected = sorted((f.line, intended_type if f == fact else f.annotation, f.returned, f.function) for f in before)
    if sorted(map(shape, after)) != expected:
        raise ValueError("repair changed unrelated return evidence")
    extension = "js" if fact.vocabulary == JS_VOCABULARY else "ts"
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True),
        changed.decode("utf-8").splitlines(keepends=True),
        fromfile="a/source." + extension, tofile="b/source." + extension, n=0))
    if not diff or len(diff.encode("utf-8")) > 4096:
        raise ValueError("repair diff budget exceeded")
    return changed, diff


def propose_ecma_repair(knowledge, source, fact, *, version, proposal, intended_type,
                         evidence, signature, epoch=None):
    review = _authorize(knowledge, fact, version=version, proposal=proposal,
        intended_type=intended_type, evidence=evidence, signature=signature,
        epoch=epoch, action="align-ecma-return-contract")
    changed, diff = build_ecma_contract_candidate(source, fact, intended_type)
    report = {"classification": "REPAIR_HYPOTHESIS_ONLY",
        "verification": "STRUCTURAL_CHECK_ONLY", "requires_confirmed_finding": True,
        "requires_maintainer_approval": True, "version": version, "proposal": proposal,
        "fact": fact.identity, "review": review, "source_digest": fact.source_digest,
        "candidate_source_digest": hashlib.sha256(changed).hexdigest(),
        "path_digest": fact.path_digest, "diff": diff,
        "limitation": "Contract intent, caller compatibility, independent finding confirmation and patch verification remain required."}
    return {**report, "report_digest": digest(report)}
