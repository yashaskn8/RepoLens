"""Bounded primitive default-argument facts and reviewed annotation repair.

The existing Fact wire fields annotation/returned/function mean declared
parameter type, observed default type and enclosing function kind here.
This separate vocabulary is never matched by a return-contract rule.
"""
import ast
import difflib
import hashlib

from app.adaptive.core import DEFAULT_ARGUMENT_VOCABULARY, Fact, MAX_FACTS, MAX_SOURCE, _literal, digest

_TYPES = {"int": "int", "float": "float", "str": "str", "bool": "bool", "none": "None"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _type(node):
    if isinstance(node, ast.Name) and node.id in {"int", "float", "str", "bool"}:
        return node.id
    if isinstance(node, ast.Constant) and node.value is None:
        return "none"
    return "unknown"


def _definitions(tree):
    """Reject module-level effects or dynamic annotation/default expressions."""
    functions = []
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if not isinstance(node, _FUNCTIONS) or node.decorator_list or getattr(node, "type_params", ()):
            return None
        args = node.args
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        parameters += [p for p in (args.vararg, args.kwarg) if p is not None]
        if any(p.annotation is not None and _type(p.annotation) == "unknown" for p in parameters):
            return None
        if node.returns is not None and _type(node.returns) == "unknown":
            return None
        if any(d is not None and _literal(d) == "unknown" for d in [*args.defaults, *args.kw_defaults]):
            return None
        functions.append(node)
    names = [fn.name for fn in functions]
    if len(names) != len(set(names)) or set(names) & set(_TYPES.values()):
        return None
    return functions


def _observations(tree):
    functions = _definitions(tree)
    if functions is None:
        return [], sum(isinstance(node, _FUNCTIONS) for node in tree.body)
    observations = []
    unsupported = 0
    for fn in functions:
        args = fn.args
        if not args.defaults and not any(d is not None for d in args.kw_defaults):
            continue
        if (len(args.args) != 1 or len(args.defaults) != 1 or args.posonlyargs
                or args.kwonlyargs or args.vararg or args.kwarg):
            unsupported += 1
            continue
        parameter, default = args.args[0], args.defaults[0]
        observations.append((fn, parameter, _type(parameter.annotation), _literal(default)))
    return observations, unsupported


def extract_default_facts(tree, repository, revision, path_digest, source_digest, diagnostics=None):
    observations, unsupported = _observations(tree)
    if len(observations) > MAX_FACTS:
        raise ValueError("fact budget exceeded")
    facts = tuple(Fact(repository, revision, source_digest, path_digest, parameter.lineno,
                       declared, observed, "async" if isinstance(fn, ast.AsyncFunctionDef) else "sync",
                       DEFAULT_ARGUMENT_VOCABULARY)
                  for fn, parameter, declared, observed in observations)
    if diagnostics is not None:
        diagnostics["unsupported_functions"] = unsupported
        diagnostics["unknown_facts"] = sum("unknown" in (f.annotation, f.returned) for f in facts)
    return facts


def build_default_candidate(source, fact, intended_type):
    if (not isinstance(source, bytes) or len(source) > MAX_SOURCE
            or fact.vocabulary != DEFAULT_ARGUMENT_VOCABULARY or fact.dependencies
            or fact.annotation not in _TYPES or fact.returned not in _TYPES
            or fact.annotation == fact.returned or intended_type != fact.returned
            or hashlib.sha256(source).hexdigest() != fact.source_digest):
        raise ValueError("unsupported or changed default argument evidence")
    text = source.decode("utf-8")
    if "\r" in text or "\x00" in text or not text.endswith("\n"):
        raise ValueError("unsupported source encoding or line endings")
    tree = ast.parse(text)
    facts = extract_default_facts(tree, fact.repository, fact.revision, fact.path_digest, fact.source_digest)
    if fact not in facts:
        raise ValueError("repair fact not reproducible")
    observations, _ = _observations(tree)
    matches = [parameter for fn, parameter, declared, observed in observations
               if (parameter.lineno, declared, observed,
                   "async" if isinstance(fn, ast.AsyncFunctionDef) else "sync") ==
                  (fact.line, fact.annotation, fact.returned, fact.function)]
    if len(matches) != 1:
        raise ValueError("ambiguous default argument evidence")
    parameter = matches[0]
    annotation = parameter.annotation
    if annotation.lineno != annotation.end_lineno:
        raise ValueError("unsupported annotation span")
    lines = source.splitlines(keepends=True)
    index = annotation.lineno - 1
    start, end = annotation.col_offset, annotation.end_col_offset
    if lines[index][start:end] != _TYPES[fact.annotation].encode("ascii"):
        raise ValueError("annotation token mismatch")
    lines[index] = lines[index][:start] + _TYPES[intended_type].encode("ascii") + lines[index][end:]
    changed = b"".join(lines)
    if len(changed) > MAX_SOURCE:
        raise ValueError("repair source budget exceeded")
    parameter.annotation = ast.parse(_TYPES[intended_type], mode="eval").body
    if ast.dump(tree, include_attributes=False) != ast.dump(ast.parse(changed.decode("utf-8")), include_attributes=False):
        raise ValueError("repair changed unrelated syntax")
    after = extract_default_facts(ast.parse(changed.decode("utf-8")), fact.repository, fact.revision,
                                  fact.path_digest, hashlib.sha256(changed).hexdigest())
    if not any(f.line == fact.line and f.annotation == intended_type and f.returned == intended_type
               and f.function == fact.function for f in after):
        raise ValueError("repair observation not resolved")
    return changed


def propose_default_repair(knowledge, source, fact, *, version, proposal, intended_type,
                           evidence, signature, epoch=None):
    from app.adaptive.remediation import _authorize
    review = _authorize(knowledge, fact, version=version, proposal=proposal,
        intended_type=intended_type, evidence=evidence, signature=signature,
        epoch=epoch, action="align-default-argument-annotation")
    changed = build_default_candidate(source, fact, intended_type)
    diff = "".join(difflib.unified_diff(source.decode("utf-8").splitlines(keepends=True),
        changed.decode("utf-8").splitlines(keepends=True), fromfile="a/source.py", tofile="b/source.py", n=0))
    if not diff or len(diff.encode("utf-8")) > 4096:
        raise ValueError("repair diff budget exceeded")
    report = {"classification": "REPAIR_HYPOTHESIS_ONLY", "verification": "STRUCTURAL_CHECK_ONLY",
        "requires_confirmed_finding": True, "requires_maintainer_approval": True,
        "version": version, "proposal": proposal, "fact": fact.identity, "review": review,
        "source_digest": fact.source_digest, "candidate_source_digest": hashlib.sha256(changed).hexdigest(),
        "path_digest": fact.path_digest, "diff": diff,
        "limitation": "Default-value agreement does not establish the intended public parameter contract; caller compatibility and intent require independent verification."}
    return {**report, "report_digest": digest(report)}
