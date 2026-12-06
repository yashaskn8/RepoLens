"""Bounded lexical return summaries over immutable Python bytes.

No imports or target code execute. Not a proof of dynamic Python semantics.
"""
import ast
import hashlib
import time
from dataclasses import dataclass

from app.adaptive.core import (Fact, MAX_FACTS, MAX_SOURCE, MAX_SUPPORT_FILES,
                               MODULE_VOCABULARY, ARGUMENT_MODULE_VOCABULARY, _literal)
from app.adaptive.module_flow import infer_argument_returns, parameters
from app.adaptive.flow import UnsupportedFlow, infer_returns

MAX_MODULE_NODES = 32768
MAX_FUNCTIONS = 256
MAX_CALL_DEPTH = 16
MAX_FILES = 64
MAX_SUMMARY_CONTEXTS = 512


@dataclass
class Module:
    path: str
    path_digest: str
    source_digest: str
    functions: dict
    imports: dict
    eligible: bool


def _signature_safe(fn):
    args = fn.args
    annotations = [fn.returns, *(arg.annotation for arg in
                    (*args.posonlyargs, *args.args, *args.kwonlyargs))]
    if args.vararg:
        annotations.append(args.vararg.annotation)
    if args.kwarg:
        annotations.append(args.kwarg.annotation)
    return (not fn.decorator_list and not getattr(fn, "type_params", ())
            and not args.defaults and not any(arg is not None for arg in args.kw_defaults)
            and all(a is None or isinstance(a, (ast.Name, ast.Constant)) for a in annotations))


def _zero_args(fn):
    args = fn.args
    return (isinstance(fn, ast.FunctionDef) and not args.posonlyargs and not args.args
            and not args.kwonlyargs and not args.vararg and not args.kwarg)


def extract_module_facts(sources, *, repository, revision, all_paths, diagnostics=None, deadline=None,
                         vocabulary=MODULE_VOCABULARY):
    """Memoize narrow acyclic summaries with explicit supporting content.

    Only unique root modules and explicit local from-imports are admitted.
    This function requires a complete admitted snapshot from its caller.
    """
    if len(sources) > MAX_FILES:
        raise ValueError("module file budget exceeded")
    argument_sensitive = vocabulary == ARGUMENT_MODULE_VOCABULARY
    if vocabulary not in (MODULE_VOCABULARY, ARGUMENT_MODULE_VOCABULARY):
        raise ValueError("unsupported module vocabulary")
    all_paths = tuple(all_paths)
    modules = {}
    node_count = function_count = unsupported = 0

    def check_deadline():
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("module analysis time budget")

    for path, (raw, path_digest, source_digest) in sorted(sources.items()):
        check_deadline()
        if len(raw) > MAX_SOURCE or hashlib.sha256(raw).hexdigest() != source_digest:
            raise ValueError("module source identity mismatch")
        tree = ast.parse(raw.decode("utf-8"))
        node_count += sum(1 for _ in ast.walk(tree))
        if node_count > MAX_MODULE_NODES:
            raise ValueError("module AST budget exceeded")
        fns = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        function_count += len(fns)
        if function_count > MAX_FUNCTIONS:
            raise ValueError("module function budget exceeded")
        if not path.endswith(".py") or "/" in path or not path[:-3].isidentifier():
            unsupported += len(fns)
            continue
        module = Module(path, path_digest, source_digest, {}, {}, True)
        names = set()
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and _signature_safe(statement):
                if statement.name in names:
                    module.eligible = False
                names.add(statement.name)
                module.functions[statement.name] = statement
            elif isinstance(statement, ast.ImportFrom) and statement.level == 0 and statement.module == "__future__" and all(
                    item.name == "annotations" and item.asname is None for item in statement.names):
                continue
            elif (isinstance(statement, ast.ImportFrom) and statement.level == 0
                  and statement.module and statement.module.isidentifier()):
                for item in statement.names:
                    name = item.asname or item.name
                    if name in names or not item.name.isidentifier():
                        module.eligible = False
                    names.add(name)
                    module.imports[name] = (statement.module + ".py", item.name)
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                continue
            else:
                module.eligible = False
        if not module.eligible:
            unsupported += len(fns)
            continue
        modules[path] = module

    eligible_cache = {}
    def eligible(path, stack=()):
        check_deadline()
        if path in stack or len(stack) >= MAX_CALL_DEPTH:
            return False
        if path in eligible_cache:
            return eligible_cache[path]
        module = modules.get(path)
        if module is None:
            return False
        stem = path[:-3].casefold()
        if any(other != path and (other.casefold().startswith(stem + "/")
                or other.casefold().startswith(stem + ".")) for other in all_paths):
            eligible_cache[path] = False
            return False
        valid = all(target in modules and symbol in modules[target].functions
                    and eligible(target, (*stack, path))
                    for target, symbol in module.imports.values())
        eligible_cache[path] = valid
        return valid

    cache = {}
    active = set()

    contexts = 0

    def analyze(path, name, arguments=None):
        nonlocal contexts
        check_deadline()
        key = (path, name, arguments)
        if key in cache:
            return cache[key]
        if any(item[:2] == key[:2] for item in active) or len(active) >= MAX_CALL_DEPTH or not eligible(path):
            raise UnsupportedFlow("unresolved module or recursive summary")
        if argument_sensitive:
            contexts += 1
            if contexts > MAX_SUMMARY_CONTEXTS:
                raise UnsupportedFlow("summary context budget")
        module = modules[path]
        fn = module.functions[name]
        active.add(key)
        try:
            dependencies = set()
            args = fn.args
            locals_ = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
            if args.vararg:
                locals_.add(args.vararg.arg)
            if args.kwarg:
                locals_.add(args.kwarg.arg)
            locals_.update(node.id for node in ast.walk(fn)
                           if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store))

            def resolve(call, supplied=None):
                if (not isinstance(call.func, ast.Name) or call.keywords
                        or (not argument_sensitive and call.args)
                        or call.func.id in locals_):
                    raise UnsupportedFlow("unresolved call")
                target = module.imports.get(call.func.id, (path, call.func.id))
                callee = modules.get(target[0])
                if callee is None or target[1] not in callee.functions:
                    raise UnsupportedFlow("unsupported callee")
                target_fn = callee.functions[target[1]]
                if argument_sensitive:
                    if not isinstance(target_fn, ast.FunctionDef) or len(parameters(target_fn)) != len(supplied):
                        raise UnsupportedFlow("unsupported callee arguments")
                elif not _zero_args(target_fn):
                    raise UnsupportedFlow("unsupported callee")
                result, support = analyze(*target, supplied)
                types = {kind for _, kind in result}
                if len(types) != 1 or (argument_sensitive and next(iter(types)).kind == "unknown") or "unknown" in types:
                    raise UnsupportedFlow("uncertain callee result")
                dependencies.update(support)
                if target[0] != path:
                    dependencies.add((callee.path_digest, callee.source_digest))
                if len(dependencies) > MAX_SUPPORT_FILES:
                    raise UnsupportedFlow("summary support budget")
                return next(iter(types))

            if argument_sensitive:
                returns = infer_argument_returns(fn, _literal, resolve, arguments)
            else:
                returns = infer_returns(fn, _literal, resolve_call=resolve, include_implicit=True)

            def import_support(p, seen):
                check_deadline()
                if p in seen:
                    return
                seen.add(p)
                other = modules[p]
                if p != path:
                    dependencies.add((other.path_digest, other.source_digest))
                    if len(dependencies) > MAX_SUPPORT_FILES:
                        raise UnsupportedFlow("summary support budget")
                for child, _ in sorted(set(other.imports.values())):
                    import_support(child, seen)

            import_support(path, set())
            dependencies.discard((module.path_digest, module.source_digest))
            result = (tuple(returns), tuple(sorted(dependencies)))
            cache[key] = result
            return result
        finally:
            active.remove(key)

    facts = []
    for path, module in sorted(modules.items()):
        for name, fn in sorted(module.functions.items(), key=lambda pair: pair[1].lineno):
            try:
                returns, support = analyze(path, name)
            except UnsupportedFlow:
                unsupported += 1
                continue
            annotation = fn.returns
            if isinstance(annotation, ast.Name) and annotation.id in {"int", "float", "str", "bool"} and (
                    annotation.id not in module.functions and annotation.id not in module.imports):
                declared = annotation.id
            elif isinstance(annotation, ast.Constant) and annotation.value is None:
                declared = "none"
            else:
                declared = "unknown"
            for line, returned in returns:
                facts.append(Fact(repository, revision, module.source_digest, module.path_digest,
                    line, declared, returned.kind if argument_sensitive else returned,
                    "async" if isinstance(fn, ast.AsyncFunctionDef) else "sync",
                    vocabulary, support))
                if len(facts) > MAX_FACTS:
                    raise ValueError("module fact budget exceeded")
    if diagnostics is not None:
        diagnostics["unsupported_functions"] = unsupported
        diagnostics["unknown_facts"] = sum("unknown" in (f.annotation, f.returned) for f in facts)
    return tuple(facts)
