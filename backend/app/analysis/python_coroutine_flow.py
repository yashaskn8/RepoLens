"""Prove coroutine-producing calls through exact, bounded Python module bindings."""

import ast
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property

from app.analysis.python_correctness import (
    CROSS_FILE_COROUTINE_DETECTOR, _FUNCTIONS, _body_nodes, _call_binds, _finding, _function_scope, _signature,
)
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
        if local[name]:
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
            return [anchor] if not any(isinstance(child, ast.Yield) for child in ast.walk(node)) else None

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


def cross_file_coroutine_findings(
    trees: dict[str, ast.Module],
    manifest_paths: set[str],
    *,
    module_loader: Callable[[str], ast.Module | None] | None = None,
    caller_paths: Iterable[str] | None = None,
    max_loaded_modules: int = _DEFAULT_MAX_LOADED_MODULES,
) -> Iterator[StaticFinding]:
    """Prove cross-file discarded coroutines using a bounded LRU AST cache."""
    flow = _CoroutineFlow(
        trees,
        manifest_paths,
        module_loader=module_loader,
        max_loaded_modules=max_loaded_modules,
    )
    ordered_callers = sorted(caller_paths) if caller_paths is not None else sorted(trees)
    count = 0
    for path in ordered_callers:
        mod = flow.get_module(path)
        if mod is None:
            continue
        tree = mod.tree
        for function in tree.body:
            if not isinstance(function, _FUNCTIONS):
                continue
            local = _function_scope(function)
            for node in _body_nodes(function.body):
                if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                    continue
                proof = flow.resolve(path, node.value, function, local)
                if proof and any(anchor["file_path"] != path for anchor in proof):
                    finding = _finding(
                        path, node, "UNAWAITED_ASYNC_CALL", "Coroutine result is discarded",
                        "The resolved call chain returns a coroutine that this standalone call discards.",
                        "Await the result in async code or assign it to an explicit task owner.",
                    )
                    finding.detector_id = CROSS_FILE_COROUTINE_DETECTOR
                    finding.raw_details["supporting_evidence"] = proof
                    yield finding
                    count += 1
                    if count == _MAX_CROSS_FILE_FINDINGS:
                        return
