"""Prove coroutine-producing calls through exact, bounded Python module bindings."""

import ast
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property
from inspect import CO_COROUTINE
from types import CodeType

from app.analysis.python_correctness import (
    CROSS_FILE_COROUTINE_DETECTOR, _FUNCTIONS, _call_binds, _contains_own_yield, _finding,
    _function_scope, _signature, compiled_discard_sites, discard_site, discarded_calls,
)
from app.execution.cooperative import check_stop_requested
from app.graph.imports import resolve_exact_python_module
from app.ingestion.parser import python_scope_bindings
from app.schemas.static_finding import StaticFinding


_MAX_BINDING_HOPS = 6
_MAX_CROSS_FILE_FINDINGS = 128
_DEFAULT_MAX_LOADED_MODULES = 256


class _Module:
    def __init__(self, tree: ast.Module):
        self.tree = tree

    @cached_property
    def bindings(self):
        return python_scope_bindings(self.tree.body)

    @cached_property
    def opaque(self) -> bool:
        return any(
            (isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names))
            or (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in {"exec", "eval", "globals", "setattr", "delattr"})
            for node in ast.walk(self.tree)
        )

    @cached_property
    def global_rebindings(self) -> set[str]:
        return {name for node in ast.walk(self.tree) if isinstance(node, ast.Global) for name in node.names}

    @cached_property
    def attribute_rebindings(self) -> set[str]:
        return {
            node.attr for node in ast.walk(self.tree)
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
        }

    @cached_property
    def definitions(self) -> dict[str, tuple[ast.stmt, str, str]]:
        result = {}
        for node in self.tree.body:
            if isinstance(node, _FUNCTIONS):
                result[node.name] = (node, "", "")
            elif isinstance(node, ast.ImportFrom):
                module = "." * node.level + (node.module or "")
                for alias in node.names:
                    result[alias.asname or alias.name] = (node, module, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname or "." not in alias.name:
                        result[alias.asname or alias.name] = (node, alias.name, "")
        return result

    def binding(self, name: str) -> tuple[ast.stmt, str, str] | None:
        if self.opaque or self.bindings[name] != 1 or name in self.global_rebindings:
            return None
        return self.definitions.get(name)


def _locator(path: str, node: ast.stmt) -> dict:
    return {"file_path": path, "start_line": node.lineno, "end_line": node.end_lineno}


class _CoroutineFlow:
    def __init__(
        self,
        trees: dict[str, ast.Module],
        manifest_paths: set[str],
        *,
        module_loader: Callable[[str], ast.Module | None] | None = None,
        max_loaded_modules: int = _DEFAULT_MAX_LOADED_MODULES,
    ):
        self.manifest_paths = manifest_paths
        self._module_loader = module_loader
        self._max_loaded_modules = max(16, max_loaded_modules)
        self._cache: OrderedDict[str, _Module | None] = OrderedDict()
        for path, tree in trees.items():
            self._put_cache(path, _Module(tree))
        self.external_loads = 0

    def _put_cache(self, path: str, mod: _Module | None) -> None:
        if path in self._cache:
            self._cache.move_to_end(path)
            self._cache[path] = mod
            return
        self._cache[path] = mod
        while len(self._cache) > self._max_loaded_modules:
            self._cache.popitem(last=False)

    def get_module(self, path: str) -> _Module | None:
        if path in self._cache:
            self._cache.move_to_end(path)
            return self._cache[path]
        if self._module_loader is None:
            return None
        tree = self._module_loader(path)
        mod = _Module(tree) if tree is not None else None
        if mod is not None:
            self.external_loads += 1
        self._put_cache(path, mod)
        return mod

    def resolve(self, path, call, function, local, visited=()):
        callee = call.func
        member = None
        caller_mod = self.get_module(path)
        if caller_mod is None:
            return None
        if isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name):
            member = callee.attr
            name = callee.value.id
            if member in caller_mod.attribute_rebindings:
                return None
        elif isinstance(callee, ast.Name):
            name = callee.id
        else:
            return None
        if local[name] or name.startswith("__") or member and member.startswith("__"):
            return None
        return self._follow(path, name, member, call, function.lineno, visited)

    def _follow(self, path, name, member, call, before_line, visited):
        key = (path, name, member)
        if len(visited) >= _MAX_BINDING_HOPS or key in visited:
            return None
        mod = self.get_module(path)
        if mod is None:
            return None
        binding = mod.binding(name)
        if binding is None:
            return None
        node, imported_module, imported_symbol = binding
        if before_line is not None and node.end_lineno >= before_line:
            return None
        visited = (*visited, key)
        anchor = _locator(path, node)
        if imported_module:
            if (member is None) != bool(imported_symbol):
                return None
            target = resolve_exact_python_module(imported_module, path, self.manifest_paths)
            if target is None or self.get_module(target) is None:
                return None
            tail = self._follow(target, member or imported_symbol, None, call, None, visited)
            return [anchor, *tail] if tail else None

        if member is not None or node.decorator_list:
            return None
        try:
            signature = _signature(node.args)
        except ValueError:
            return None
        if not _call_binds(call, signature):
            return None
        if isinstance(node, ast.AsyncFunctionDef):
            return None if _contains_own_yield(node) else [anchor]

        body = node.body[1:] if ast.get_docstring(node, clean=False) is not None else node.body
        if len(body) != 1 or not isinstance(body[0], ast.Return) or not isinstance(body[0].value, ast.Call):
            return None
        forwarded = body[0].value
        parameters = signature.parameters
        for arg in (*forwarded.args, *(kw.value for kw in forwarded.keywords)):
            if not isinstance(arg, ast.Constant) and not (isinstance(arg, ast.Name) and arg.id in parameters):
                return None
        tail = self.resolve(path, forwarded, node, _function_scope(node), visited)
        return [anchor, *tail] if tail else None


def verify_coroutine_chain(sources, paths, primary, support) -> bool:
    """Re-resolve the call against attested modules and check the compiler's return kind."""
    try:
        trees = {path: ast.parse(source) for path, source in sources.items()}
        compiled = {path: compile(source, "<verified-source>", "exec", dont_inherit=True, optimize=0)
                    for path, source in sources.items()}
        flow = _CoroutineFlow(trees, paths)
        calls = [(fn, local, stmt) for fn, local, stmt in discarded_calls(trees[primary.file_path])
                 if stmt.lineno == primary.start_line == primary.end_line]
        if len(calls) != 1:
            return False
        fn, local, stmt = calls[0]
        if discard_site(stmt.value) not in compiled_discard_sites(compiled[primary.file_path]):
            return False
        proof = flow.resolve(primary.file_path, stmt.value, fn, local)
        if proof != [dict(file_path=e.file_path, start_line=e.start_line, end_line=e.end_line) for e in support]:
            return False
        target = support[-1]
        return any(isinstance(code, CodeType) and code.co_firstlineno == target.start_line
                   and code.co_flags & CO_COROUTINE for code in compiled[target.file_path].co_consts)
    except (SyntaxError, TypeError, ValueError, KeyError, RecursionError, OverflowError):
        return False


def cross_file_coroutine_findings(
    trees: dict[str, ast.Module],
    manifest_paths: set[str],
    *,
    module_loader: Callable[[str], ast.Module | None] | None = None,
    caller_paths: Iterable[str] | None = None,
    max_loaded_modules: int = _DEFAULT_MAX_LOADED_MODULES,
    include_documented_calls: bool = False,
) -> Iterator[StaticFinding]:
    """Share the bounded, source-attested AST cache between cross-file analyses."""
    from app.analysis.python_correctness import imported_call_findings

    flow = _CoroutineFlow(
        trees,
        manifest_paths,
        module_loader=module_loader,
        max_loaded_modules=max_loaded_modules,
    )
    ordered_callers = sorted(caller_paths) if caller_paths is not None else sorted(trees)

    def load(target):
        item = flow.get_module(target)
        return item.tree if item else None

    # Prefer diverse terminal definitions, then distinct callers, then repeats.
    # Traversal never stops simply because a result list filled.
    first = {}
    callers = {}
    repeats = []
    for path in ordered_callers:
        check_stop_requested()
        mod = flow.get_module(path)
        if mod is None:
            continue
        tree = mod.tree
        if include_documented_calls:
            yield from imported_call_findings(path, tree, manifest_paths, load)
        for function, local, node in discarded_calls(tree):
            proof = flow.resolve(path, node.value, function, local)
            if not proof or not any(anchor["file_path"] != path for anchor in proof):
                continue
            key = (proof[-1]["file_path"], proof[-1]["start_line"])
            caller = (path, key)
            full = len(first) + len(callers) + len(repeats) >= _MAX_CROSS_FILE_FINDINGS
            if full and key in first and (not repeats or first[key].evidence.file_path == path or caller in callers):
                continue
            if len(first) >= _MAX_CROSS_FILE_FINDINGS:
                continue
            finding = _finding(
                path, node, "UNAWAITED_ASYNC_CALL", "Coroutine result is discarded",
                "The resolved call chain returns a coroutine that this standalone call discards.",
                "Await the result in async code or assign it to an explicit task owner.",
            )
            finding.detector_id = CROSS_FILE_COROUTINE_DETECTOR
            finding.raw_details["supporting_evidence"] = proof
            if full:
                if repeats:
                    repeats.pop()
                else:
                    callers.popitem()
            if key not in first:
                first[key] = finding
            elif first[key].evidence.file_path != path and caller not in callers:
                callers[caller] = finding
            else:
                repeats.append(finding)
    yield from first.values()
    yield from callers.values()
    yield from repeats
