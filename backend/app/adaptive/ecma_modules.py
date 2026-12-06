"""Bounded static ECMAScript module summaries over admitted immutable blobs.

Only simple declarations, explicit relative named imports and named exports
are supported. No package loader, target execution or runtime type proof.
"""
import hashlib
import posixpath
import re
import time
from dataclasses import dataclass

from app.adaptive.core import (Fact, MAX_FACTS, MAX_SOURCE, MAX_SUPPORT_FILES,
    ECMA_MODULE_VOCABULARIES, JS_VOCABULARIES, features_for)
from app.adaptive.ecmascript import _named, _raw, _infer_body, JSDOC
from app.adaptive.flow import UnsupportedFlow
from app.ingestion.parser import parse_syntax_tree

MAX_FILES = 64
MAX_NODES = 32768
MAX_FUNCTIONS = 256
MAX_CONTEXTS = 512
MAX_DEPTH = 16
MAX_PARAMETERS = 4
IDENTIFIER = rb"[A-Za-z_$][A-Za-z0-9_$]*"
NAME = re.compile(IDENTIFIER)
IMPORT = re.compile(rb"import\s*\{\s*(" + IDENTIFIER + rb"(?:\s+as\s+" + IDENTIFIER
                    + rb")?(?:\s*,\s*" + IDENTIFIER + rb"(?:\s+as\s+" + IDENTIFIER
                    + rb")?)*)\s*\}\s*from\s*(['\"])(\./[A-Za-z0-9_./-]+)\2\s*;?")


@dataclass
class Module:
    raw: bytes
    path_digest: str
    source_digest: str
    functions: dict
    imports: dict
    exports: set


def _name(raw, node):
    if node is None or node.type != "identifier" or not NAME.fullmatch(_raw(raw, node)):
        raise UnsupportedFlow("unsupported identifier")
    return _raw(raw, node)


def _parameters(raw, fn):
    params = fn.child_by_field_name("parameters")
    if params is None:
        raise UnsupportedFlow("missing parameters")
    names = []
    for param in _named(params):
        if param.type == "required_parameter":
            # Only a plain identifier and an optional type annotation; no
            # parameter properties, defaults, destructuring or modifiers.
            children = _named(param)
            if not children or len(children) > 2 or (len(children) == 2 and children[1].type != "type_annotation"):
                raise UnsupportedFlow("unsupported parameter shape")
            param = children[0]
        names.append(_name(raw, param))
    if len(names) > MAX_PARAMETERS or len(set(names)) != len(names):
        raise UnsupportedFlow("parameter budget")
    return tuple(names)


def extract_ecma_module_facts(sources, *, repository, revision, all_paths,
                              vocabulary, diagnostics=None, deadline=None):
    if vocabulary not in ECMA_MODULE_VOCABULARIES or len(sources) > MAX_FILES:
        raise ValueError("unsupported module input")
    js = vocabulary in JS_VOCABULARIES
    suffix = ".js" if js else ".ts"
    modules = {}
    unsupported = nodes = functions = 0

    def check():
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("ECMAScript module deadline")

    for path, (raw, path_digest, source_digest) in sorted(sources.items()):
        check()
        if len(raw) > MAX_SOURCE or hashlib.sha256(raw).hexdigest() != source_digest:
            raise ValueError("module source identity mismatch")
        raw.decode("utf-8")
        tree = parse_syntax_tree("javascript" if js else "typescript", raw)
        if tree is None or tree.has_error:
            raise ValueError("ECMAScript syntax unavailable")
        pending = [tree]
        while pending:
            node = pending.pop()
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError("module AST budget exceeded")
            pending.extend(node.children)
        candidates = []
        previous = None
        for node in tree.named_children:
            fn = node.child_by_field_name("declaration") if node.type == "export_statement" else node
            if fn is not None and fn.type in {"function_declaration", "generator_function_declaration", "function_signature"}:
                candidates.append((node, fn, previous))
            previous = node
        functions += len(candidates)
        if functions > MAX_FUNCTIONS:
            raise ValueError("module function budget exceeded")
        if not path.endswith(suffix) or any(p in ("", ".", "..") for p in path.split("/")):
            unsupported += len(candidates)
            continue
        module = Module(raw, path_digest, source_digest, {}, {}, set())
        valid = True
        declarations = {outer.start_byte: (fn, prev) for outer, fn, prev in candidates}
        for outer in tree.named_children:
            if outer.type == "comment":
                continue
            try:
                if outer.type == "import_statement":
                    match = IMPORT.fullmatch(_raw(raw, outer).strip())
                    if not match:
                        raise UnsupportedFlow("unsupported import")
                    relative = match.group(3).decode("ascii")
                    if not relative.endswith(suffix) or any(p in ("", ".", "..") for p in relative[2:].split("/")):
                        raise UnsupportedFlow("unsupported import path")
                    target = posixpath.join(posixpath.dirname(path), relative[2:])
                    for item in match.group(1).split(b","):
                        parts = item.split()
                        original, local = parts[0], parts[-1]
                        if local in module.imports or local in module.functions:
                            raise UnsupportedFlow("duplicate module binding")
                        module.imports[local] = (target, original)
                elif outer.start_byte in declarations:
                    fn, prev = declarations[outer.start_byte]
                    if fn.type != "function_declaration" or any(
                            child.type in {"async", "*", "type_parameters"} for child in fn.children):
                        raise UnsupportedFlow("unsupported function declaration")
                    name = _name(raw, fn.child_by_field_name("name"))
                    if name in module.functions or name in module.imports:
                        raise UnsupportedFlow("duplicate module binding")
                    if outer.type == "export_statement":
                        if not re.fullmatch(rb"export\s+", raw[outer.start_byte:fn.start_byte]):
                            raise UnsupportedFlow("unsupported export")
                        module.exports.add(name)
                    body = fn.child_by_field_name("body")
                    if body is None:
                        raise UnsupportedFlow("missing body")
                    params = _parameters(raw, fn)
                    annotation = "unknown"
                    if js and prev is not None and prev.type == "comment" and not raw[prev.end_byte:outer.start_byte].strip():
                        doc = JSDOC.fullmatch(_raw(raw, prev))
                        if doc:
                            annotation = doc.group(1).decode("ascii")
                    elif not js:
                        declared = fn.child_by_field_name("return_type")
                        if declared is not None:
                            token = _raw(raw, declared).decode("utf-8").strip()
                            token = token[1:].strip() if token.startswith(":") else ""
                            if token in features_for(vocabulary)["annotation"]:
                                annotation = token
                    module.functions[name] = (fn, body, params, annotation)
                else:
                    raise UnsupportedFlow("unsupported module initialization")
            except UnsupportedFlow:
                valid = False
                break
        if valid:
            modules[path] = module
        else:
            unsupported += len(candidates)

    # Explicit same-language file paths only; no extension inference, aliases,
    # packages, loader hooks or cyclic initialization.
    folded = {}
    for path in all_paths:
        folded[path.casefold()] = folded.get(path.casefold(), 0) + 1
    eligible_cache = {}

    def eligible(path, stack=()):
        check()
        if path in stack or len(stack) >= MAX_DEPTH:
            return False
        if path in eligible_cache:
            return eligible_cache[path]
        m = modules.get(path)
        valid = m is not None and folded.get(path.casefold()) == 1 and all(
            target in modules and name in modules[target].exports and eligible(target, (*stack, path))
            for target, name in m.imports.values())
        eligible_cache[path] = valid
        return valid

    cache = {}
    active = set()
    contexts = 0

    def analyze(path, name, arguments):
        nonlocal contexts
        check()
        key = (path, name, arguments)
        if key in cache:
            return cache[key]
        if any(k[:2] == key[:2] for k in active) or len(active) >= MAX_DEPTH or not eligible(path):
            raise UnsupportedFlow("unresolved or recursive module summary")
        contexts += 1
        if contexts > MAX_CONTEXTS:
            raise UnsupportedFlow("module summary budget")
        m = modules[path]
        fn, body, params, _ = m.functions[name]
        if len(params) != len(arguments):
            raise UnsupportedFlow("argument count mismatch")
        # Precollect lexical names to respect shadowing/temporal dead zones
        # even when a declaration appears after a return.
        locals_ = set(params)
        pending = [body]
        while pending:
            node = pending.pop()
            if node.type == "variable_declarator":
                locals_.add(_name(m.raw, node.child_by_field_name("name")))
            elif node.type in {"function_declaration", "function_expression", "arrow_function",
                               "class_declaration", "class", "with_statement"}:
                raise UnsupportedFlow("unsupported nested scope")
            if node.type == "identifier":
                _name(m.raw, node)
            pending.extend(node.named_children)
        support = set()
        def add_support(p, seen):
            check()
            if p in seen:
                return
            seen.add(p)
            other = modules[p]
            if p != path:
                support.add((other.path_digest, other.source_digest))
                if len(support) > MAX_SUPPORT_FILES:
                    raise UnsupportedFlow("support budget")
            for child, _ in sorted(set(other.imports.values())):
                add_support(child, seen)
        add_support(path, set())

        def resolve(call, env, evaluate):
            function = call.child_by_field_name("function")
            target_name = _name(m.raw, function)
            args = call.child_by_field_name("arguments")
            if args is None or target_name in locals_ or target_name in env:
                raise UnsupportedFlow("unresolved lexical call")
            # Admit only a plain identifier followed by an argument list.
            # Optional-call punctuation differs between grammar versions.
            if m.raw[function.end_byte:args.start_byte].strip() or any(
                    child.type in {"optional_chain", "type_arguments", "?."} for child in call.children):
                raise UnsupportedFlow("unsupported call form")
            values = tuple(evaluate(arg, env) for arg in _named(args))
            if len(values) > MAX_PARAMETERS or "unknown" in values:
                raise UnsupportedFlow("uncertain call arguments")
            target, symbol = m.imports.get(target_name, (path, target_name))
            if target not in modules or symbol not in modules[target].functions:
                raise UnsupportedFlow("unresolved call target")
            returned, deps = analyze(target, symbol, values)
            kinds = {kind for _, kind in returned}
            if len(kinds) != 1 or "unknown" in kinds:
                raise UnsupportedFlow("uncertain call result")
            support.update(deps)
            if len(support) > MAX_SUPPORT_FILES:
                raise UnsupportedFlow("support budget")
            return next(iter(kinds))

        active.add(key)
        try:
            returns = _infer_body(m.raw, fn, body, resolve_call=resolve,
                                  bindings={p: (v, True) for p, v in zip(params, arguments)})
            result = (returns, tuple(sorted(support)))
            cache[key] = result
            return result
        finally:
            active.remove(key)

    facts = []
    for path, m in sorted(modules.items()):
        for name, (fn, _, params, annotation) in sorted(m.functions.items(), key=lambda item: item[1][0].start_byte):
            try:
                returns, support = analyze(path, name, ("unknown",) * len(params))
            except (UnsupportedFlow, RecursionError):
                unsupported += 1
                continue
            for line, kind in returns:
                facts.append(Fact(repository, revision, m.source_digest, m.path_digest,
                                  line, annotation, kind, "sync", vocabulary, support))
                if len(facts) > MAX_FACTS:
                    raise ValueError("module fact budget")
    if diagnostics is not None:
        diagnostics["unsupported_functions"] = unsupported
        diagnostics["unknown_facts"] = sum("unknown" in (f.annotation, f.returned) for f in facts)
    return tuple(facts)
