"""Prove coroutine returns and blocking effects through bounded Python module bindings."""

import ast
from collections.abc import Iterator
from functools import cached_property

from app.analysis.python_correctness import (
    CROSS_FILE_BLOCKING_DETECTOR, CROSS_FILE_COROUTINE_DETECTOR, _FUNCTIONS,
    _body_nodes, _call_binds, _contains_own_yield, _finding, _function_scope,
    _positive_sleep_argument, _reachable, _signature,
)
from app.graph.imports import resolve_exact_python_module
from app.ingestion.parser import python_scope_bindings
from app.schemas.static_finding import StaticFinding


_MAX_BINDING_HOPS = 6
_MAX_CROSS_FILE_FINDINGS = 128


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


def _statement_call(statement: ast.stmt) -> ast.Call | None:
    if isinstance(statement, (ast.Expr, ast.Return)) and isinstance(statement.value, ast.Call):
        return statement.value
    return None


def _first_effect(statements: list[ast.stmt]) -> ast.Call | None:
    """Follow a helper's first executable statement only when its effect is unambiguous."""
    for statement in statements:
        if isinstance(statement, ast.Pass) or (
            isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
        ):
            continue
        if isinstance(statement, ast.If) and isinstance(statement.test, ast.Constant):
            selected = statement.body if statement.test.value else statement.orelse
            if not selected:
                continue
            return _first_effect(selected)
        return _statement_call(statement)
    return None


def _blocking_call_sites(statements: list[ast.stmt], parameters: set[str]) -> Iterator[ast.Call]:
    """Consider straight-line calls and simple branches that may execute."""
    for statement in _reachable(statements):
        if isinstance(statement, ast.If):
            if isinstance(statement.test, ast.Constant):
                chosen = statement.body if statement.test.value else statement.orelse
                yield from _blocking_call_sites(chosen, parameters)
            elif isinstance(statement.test, ast.Name) and statement.test.id in parameters:
                yield from _blocking_call_sites(statement.body, parameters)
                yield from _blocking_call_sites(statement.orelse, parameters)
            continue
        call = _statement_call(statement)
        if call is not None:
            yield call


class _CallFlow:
    def __init__(self, trees: dict[str, ast.Module], manifest_paths: set[str]):
        self.modules = {path: _Module(tree) for path, tree in trees.items()}
        self.manifest_paths = manifest_paths

    @cached_property
    def sleep_rebound(self) -> bool:
        return any("sleep" in module.attribute_rebindings for module in self.modules.values())

    def resolve(self, path, call, function, local, visited=(), *, blocking=False):
        callee = call.func
        member = None
        if isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name):
            member = callee.attr
            name = callee.value.id
            if member in self.modules[path].attribute_rebindings:
                return None
        elif isinstance(callee, ast.Name):
            name = callee.id
        else:
            return None
        if local[name]:
            return None
        return self._follow(path, name, member, call, function.lineno, visited, blocking)

    def _follow(self, path, name, member, call, before_line, visited, blocking):
        key = (path, name, member)
        if len(visited) >= _MAX_BINDING_HOPS or key in visited:
            return None
        binding = self.modules[path].binding(name)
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
            if blocking and imported_module == "time":
                if ((member or imported_symbol) == "sleep"
                    and not self.sleep_rebound and _positive_sleep_argument(call)):
                    return [anchor]
                return None
            target = resolve_exact_python_module(imported_module, path, self.manifest_paths)
            if target not in self.modules:
                return None
            tail = self._follow(target, member or imported_symbol, None, call, None, visited, blocking)
            return [anchor, *tail] if tail else None

        if member is not None or node.decorator_list:
            return None
        try:
            signature = _signature(node.args)
        except ValueError:
            return None
        if not _call_binds(call, signature):
            return None
        if blocking:
            if not isinstance(node, ast.FunctionDef) or _contains_own_yield(node):
                return None
            effect = _first_effect(node.body)
            if effect is None:
                return None
            # Arbitrary helper arguments can throw before the call starts.
            if any(not isinstance(arg, ast.Constant) for arg in (
                *effect.args, *(kw.value for kw in effect.keywords),
            )):
                return None
            tail = self.resolve(path, effect, node, _function_scope(node), visited, blocking=True)
            return [anchor, _locator(path, effect), *tail] if tail else None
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


def cross_file_coroutine_findings(trees: dict[str, ast.Module], manifest_paths: set[str]) -> Iterator[StaticFinding]:
    flow = _CallFlow(trees, manifest_paths)
    count = 0
    for path, tree in trees.items():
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


def cross_file_blocking_findings(trees: dict[str, ast.Module], manifest_paths: set[str]) -> Iterator[StaticFinding]:
    flow = _CallFlow(trees, manifest_paths)
    count = 0
    for path, tree in trees.items():
        for function in tree.body:
            if not isinstance(function, ast.AsyncFunctionDef):
                continue
            local = _function_scope(function)
            args = function.args
            parameters = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
                          if local[arg.arg] == 1}
            for call in _blocking_call_sites(function.body, parameters):
                proof = flow.resolve(path, call, function, local, blocking=True)
                if not proof or len(proof) > _MAX_BINDING_HOPS or all(anchor["file_path"] == path for anchor in proof):
                    continue
                finding = _finding(
                    path, call, "ASYNC_BLOCKING_CALL", "Synchronous sleep in async code",
                    "When reached, the resolved synchronous helper calls time.sleep on the async function's thread.",
                    "Use an awaited asynchronous delay or explicitly run the synchronous helper on a worker thread.",
                )
                finding.detector_id = CROSS_FILE_BLOCKING_DETECTOR
                finding.raw_details["supporting_evidence"] = proof
                yield finding
                count += 1
                if count == _MAX_CROSS_FILE_FINDINGS:
                    return
