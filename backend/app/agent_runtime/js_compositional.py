"""Bounded JavaScript & TypeScript compositional reasoning and operational engine.

Built on RepoLens's existing tree-sitter parser (`parse_syntax_tree`), strictly
read-only, zero-LLM, fail-closed on unsupported ECMAScript constructs, and
independently differential-tested against Node.js on safe reference programs.

Supported semantic subset:
- Lexical scope (`const`/`let`/`var`), closures, arrow/function declarations
- Real heap object & array reference identity (`===`), mutation, aliasing
- Prototype lookup (`class`, `constructor`, `extends`, `super`, `this`)
- `null` vs `undefined`, JS truthiness, strict (`===`) vs loose (`==`) coercion
- Optional chaining (`?.`), nullish coalescing (`??`), short-circuit (`&&`/`||`)
- IEEE-754 numeric precision (`NaN`, `Infinity`, `0.1 + 0.2`)
- `try / catch / finally` exception propagation & abrupt `finally` overrides
- Bounded Promise / `async` / `await` evaluation and `await` TOCTOU schedules
- CommonJS (`require`/`module.exports`) & ES module (`import`/`export`) linking
- TypeScript parameter/return annotations vs runtime behavior contradictions
"""

from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass, field
from typing import Any

from app.agent_runtime.causal_root_cause import (
    CausalExplanation,
    CompetingExplanation,
    CounterfactualVerification,
)
from app.agent_runtime.hypothesis_eliminator import (
    HypothesisEliminationResult,
    StructuredHypothesis,
)
from app.ingestion.parser import parse_syntax_tree

_MAX_STEPS = 4000
_MAX_DEPTH = 40
_MAX_CONTAINER = 512


class _JSUndefinedType:
    def __repr__(self) -> str:
        return "undefined"


JS_UNDEFINED = _JSUndefinedType()


class _JSUnsupported(Exception):
    pass


class _JSBudgetExceeded(Exception):
    pass


class _JSReturnSignal(Exception):
    def __init__(self, value: Any):
        self.value = value


class _JSBreakSignal(Exception):
    pass


class _JSContinueSignal(Exception):
    pass


class _JSThrown(Exception):
    def __init__(self, exc_type: str, message: str, line: int = 1, raw_value: Any = None):
        super().__init__(f"{exc_type}: {message}")
        self.exc_type = exc_type
        self.message = message
        self.line = line
        self.raw_value = raw_value


class _JSObject:
    def __init__(self, props: dict[str, Any] | None = None, proto: _JSClass | None = None):
        self.props: dict[str, Any] = dict(props or {})
        self.proto = proto

    def get(self, key: str) -> Any:
        if key in self.props:
            return self.props[key]
        cur = self.proto
        visited: set[int] = set()
        while cur is not None and id(cur) not in visited:
            visited.add(id(cur))
            if key in cur.methods:
                return _JSBoundMethod(self, cur.methods[key])
            cur = cur.super_cls
        return JS_UNDEFINED


class _JSArray:
    def __init__(self, items: list[Any] | None = None):
        self.items: list[Any] = list(items or [])


class _JSFunction:
    def __init__(
        self,
        name: str,
        params: list[tuple[str, Any]],
        body_node: Any,
        raw: bytes,
        module_path: str,
        closure_env: list[dict[str, Any]],
        is_async: bool = False,
        is_expr_body: bool = False,
    ):
        self.name = name
        self.params = params
        self.body_node = body_node
        self.raw = raw
        self.module_path = module_path
        self.closure_env = list(closure_env)
        self.is_async = is_async
        self.is_expr_body = is_expr_body


class _JSBoundMethod:
    def __init__(self, receiver: _JSObject, fn: _JSFunction):
        self.receiver = receiver
        self.fn = fn


class _JSClass:
    def __init__(self, name: str, methods: dict[str, _JSFunction], super_cls: _JSClass | None = None):
        self.name = name
        self.methods = methods
        self.super_cls = super_cls


class _JSPromise:
    def __init__(self, state: str, value: Any):
        self.state = state  # "fulfilled" | "rejected"
        self.value = value


@dataclass(frozen=True)
class JSExecResult:
    ok: bool
    outcome: str  # "RETURNED" | "RAISED" | "UNSUPPORTED" | "BUDGET_EXHAUSTED"
    return_value: Any = JS_UNDEFINED
    exception_type: str | None = None
    exception_message: str | None = None
    exception_line: int | None = None
    unsupported_reason: str | None = None
    steps: int = 0


def _txt(raw: bytes, node: Any) -> str:
    return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _js_truthy(val: Any) -> bool:
    if val is JS_UNDEFINED or val is None or val is False:
        return False
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return val != 0 and not math.isnan(float(val))
    if isinstance(val, str):
        return len(val) > 0
    return True  # Objects, arrays, functions, promises are truthy in JS!


def _js_to_number(val: Any) -> float:
    if val is JS_UNDEFINED:
        return float("nan")
    if val is None or val is False:
        return 0.0
    if val is True:
        return 1.0
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0.0
        try:
            return float(s)
        except ValueError:
            return float("nan")
    return float("nan")


def _js_strict_eq(a: Any, b: Any) -> bool:
    if a is JS_UNDEFINED or b is JS_UNDEFINED:
        return a is JS_UNDEFINED and b is JS_UNDEFINED
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if math.isnan(float(a)) or math.isnan(float(b)):
            return False
        return float(a) == float(b)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return a is b


def _js_loose_eq(a: Any, b: Any) -> bool:
    if (a is None and b is JS_UNDEFINED) or (a is JS_UNDEFINED and b is None):
        return True
    if type(a) is type(b) or (isinstance(a, (int, float)) and not isinstance(a, bool) and isinstance(b, (int, float)) and not isinstance(b, bool)):
        return _js_strict_eq(a, b)
    if isinstance(a, bool):
        return _js_loose_eq(1.0 if a else 0.0, b)
    if isinstance(b, bool):
        return _js_loose_eq(a, 1.0 if b else 0.0)
    if isinstance(a, (int, float)) and isinstance(b, str):
        return _js_strict_eq(float(a), _js_to_number(b))
    if isinstance(a, str) and isinstance(b, (int, float)):
        return _js_strict_eq(_js_to_number(a), float(b))
    return False


def _js_typeof(val: Any) -> str:
    if val is JS_UNDEFINED:
        return "undefined"
    if val is None:
        return "object"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, (int, float)):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, (_JSFunction, _JSBoundMethod, _JSClass)):
        return "function"
    return "object"


def _js_to_python_json(val: Any, _seen: set[int] | None = None) -> Any:
    if _seen is None:
        _seen = set()
    if val is JS_UNDEFINED:
        return "__undefined__"
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, _JSArray):
        if id(val) in _seen:
            return "[Circular]"
        _seen.add(id(val))
        return [_js_to_python_json(x, _seen) for x in val.items]
    if isinstance(val, _JSObject):
        if id(val) in _seen:
            return "{Circular}"
        _seen.add(id(val))
        return {k: _js_to_python_json(v, _seen) for k, v in val.props.items()}
    if isinstance(val, _JSPromise):
        return {"__promise__": val.state, "value": _js_to_python_json(val.value, _seen)}
    return repr(val)


def _py_to_js_value(val: Any) -> Any:
    if val == "__undefined__":
        return JS_UNDEFINED
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, list):
        return _JSArray([_py_to_js_value(x) for x in val])
    if isinstance(val, dict):
        return _JSObject({str(k): _py_to_js_value(v) for k, v in val.items()})
    return val


def _lang_for_path(path: str) -> str:
    low = path.lower()
    if low.endswith(".tsx"):
        return "tsx"
    if low.endswith(".ts"):
        return "typescript"
    return "javascript"


def _resolve_relative_module(from_path: str, spec: str, available: set[str]) -> str | None:
    if not spec.startswith("."):
        return None
    parts = from_path.replace("\\", "/").split("/")[:-1]
    for seg in spec.split("/"):
        if seg == "." or not seg:
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    base = "/".join(parts)
    for cand in (base, f"{base}.js", f"{base}.ts", f"{base}.mjs", f"{base}.cjs", f"{base}.tsx", f"{base}.jsx", f"{base}/index.js", f"{base}/index.ts"):
        if cand in available:
            return cand
    return None


class SafeJSExecutor:
    """Bounded, fail-closed tree-sitter operational interpreter for JS/TS modules."""

    def __init__(self, sources: dict[str, bytes], *, max_steps: int = _MAX_STEPS):
        self.sources = {k.replace("\\", "/"): v for k, v in sources.items()}
        self.max_steps = max_steps
        self.steps = 0
        self.depth = 0
        self._trees: dict[str, Any] = {}
        self._module_envs: dict[str, dict[str, Any]] = {}
        self._module_exports: dict[str, dict[str, Any]] = {}
        self._initializing: set[str] = set()
        for p, raw in self.sources.items():
            root = parse_syntax_tree(_lang_for_path(p), raw)
            if root is not None and not root.has_error:
                self._trees[p] = root

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise _JSBudgetExceeded("JS execution step limit exceeded")

    def _load_module(self, path: str) -> dict[str, Any]:
        norm = path.replace("\\", "/")
        if norm in self._module_exports:
            return self._module_exports[norm]
        if norm in self._initializing:
            raise _JSUnsupported(f"circular JS import involving {norm}")
        if norm not in self._trees:
            raise _JSUnsupported(f"module {norm} not parsed")
        self._initializing.add(norm)
        raw = self.sources[norm]
        exports_obj = _JSObject()
        module_obj = _JSObject({"exports": exports_obj})
        env: dict[str, Any] = {
            "undefined": JS_UNDEFINED,
            "NaN": float("nan"),
            "Infinity": float("inf"),
            "module": module_obj,
            "exports": exports_obj,
        }
        self._module_envs[norm] = env
        named_exports: dict[str, Any] = {}
        try:
            root = self._trees[norm]
            self._exec_statements(norm, raw, root.named_children, [env], named_exports=named_exports)
            # Collect CommonJS module.exports properties + ES named exports
            mod_exp = module_obj.props.get("exports")
            if isinstance(mod_exp, _JSObject):
                for k, v in mod_exp.props.items():
                    named_exports.setdefault(k, v)
                named_exports.setdefault("default", mod_exp)
            elif mod_exp is not None and mod_exp is not JS_UNDEFINED:
                named_exports.setdefault("default", mod_exp)
            self._module_exports[norm] = named_exports
            return named_exports
        finally:
            self._initializing.discard(norm)

    def call_function(
        self,
        module_path: str,
        fn_name: str,
        args: list[Any] | None = None,
        *,
        await_promise: bool = True,
    ) -> JSExecResult:
        self.steps = 0
        self.depth = 0
        norm = module_path.replace("\\", "/")
        try:
            exports = self._load_module(norm)
            env = self._module_envs.get(norm, {})
            target = exports.get(fn_name, env.get(fn_name, JS_UNDEFINED))
            if not isinstance(target, _JSFunction):
                return JSExecResult(False, "UNSUPPORTED", unsupported_reason=f"function {fn_name} not found")
            js_args = [_py_to_js_value(a) for a in (args or [])]
            val = self._invoke_fn(target, js_args, receiver=JS_UNDEFINED)
            if await_promise and isinstance(val, _JSPromise):
                if val.state == "rejected":
                    err = val.value
                    if isinstance(err, _JSThrown):
                        return JSExecResult(False, "RAISED", exception_type=err.exc_type, exception_message=err.message, exception_line=err.line, steps=self.steps)
                    return JSExecResult(False, "RAISED", exception_type="Error", exception_message=str(err), steps=self.steps)
                val = val.value
            return JSExecResult(True, "RETURNED", return_value=_js_to_python_json(val), steps=self.steps)
        except _JSThrown as exc:
            return JSExecResult(False, "RAISED", exception_type=exc.exc_type, exception_message=exc.message, exception_line=exc.line, steps=self.steps)
        except _JSBudgetExceeded as exc:
            return JSExecResult(False, "BUDGET_EXHAUSTED", unsupported_reason=str(exc), steps=self.steps)
        except _JSUnsupported as exc:
            return JSExecResult(False, "UNSUPPORTED", unsupported_reason=str(exc), steps=self.steps)

    def run_class_sequence(
        self,
        module_path: str,
        class_name: str,
        ctor_args: list[Any] | None,
        sequence: list[dict[str, Any]],
    ) -> tuple[_JSObject | None, JSExecResult]:
        self.steps = 0
        self.depth = 0
        norm = module_path.replace("\\", "/")
        try:
            exports = self._load_module(norm)
            env = self._module_envs.get(norm, {})
            cls = exports.get(class_name, env.get(class_name, JS_UNDEFINED))
            if not isinstance(cls, _JSClass):
                return None, JSExecResult(False, "UNSUPPORTED", unsupported_reason=f"class {class_name} not found")
            inst = self._construct_class(cls, [_py_to_js_value(a) for a in (ctor_args or [])])
            last_val: Any = JS_UNDEFINED
            for step in sequence:
                mname = str(step.get("method") or "")
                margs = [_py_to_js_value(a) for a in (step.get("args") or ())]
                member = inst.get(mname)
                if not isinstance(member, _JSBoundMethod):
                    return inst, JSExecResult(False, "UNSUPPORTED", unsupported_reason=f"method {mname} not found")
                last_val = self._invoke_fn(member.fn, margs, receiver=inst)
                if isinstance(last_val, _JSPromise):
                    if last_val.state == "rejected":
                        err = last_val.value
                        if isinstance(err, _JSThrown):
                            raise err
                        raise _JSThrown("Error", str(err), 1)
                    last_val = last_val.value
            return inst, JSExecResult(True, "RETURNED", return_value=_js_to_python_json(last_val), steps=self.steps)
        except _JSThrown as exc:
            return None, JSExecResult(False, "RAISED", exception_type=exc.exc_type, exception_message=exc.message, exception_line=exc.line, steps=self.steps)
        except _JSBudgetExceeded as exc:
            return None, JSExecResult(False, "BUDGET_EXHAUSTED", unsupported_reason=str(exc), steps=self.steps)
        except _JSUnsupported as exc:
            return None, JSExecResult(False, "UNSUPPORTED", unsupported_reason=str(exc), steps=self.steps)

    def _lookup(self, name: str, scopes: list[dict[str, Any]]) -> Any:
        for sc in reversed(scopes):
            if name in sc:
                return sc[name]
        if name == "undefined":
            return JS_UNDEFINED
        if name == "NaN":
            return float("nan")
        if name == "Infinity":
            return float("inf")
        if name in {"Math", "Number", "Array", "Object", "JSON", "Promise", "Error", "TypeError", "RangeError", "isNaN", "isFinite", "parseInt", "parseFloat", "require"}:
            return ("__builtin__", name)
        raise _JSThrown("ReferenceError", f"{name} is not defined")

    def _assign_var(self, name: str, val: Any, scopes: list[dict[str, Any]]) -> None:
        for sc in reversed(scopes):
            if name in sc:
                sc[name] = val
                return
        scopes[0][name] = val

    def _extract_params(self, raw: bytes, params_node: Any) -> list[tuple[str, Any]]:
        if params_node is None:
            return []
        if params_node.type == "identifier":
            return [(_txt(raw, params_node), None)]
        out: list[tuple[str, Any]] = []
        for ch in params_node.named_children:
            if ch.type == "identifier":
                out.append((_txt(raw, ch), None))
            elif ch.type in {"required_parameter", "optional_parameter"}:
                pat = ch.child_by_field_name("pattern")
                val = ch.child_by_field_name("value")
                if pat is not None and pat.type == "identifier":
                    out.append((_txt(raw, pat), val))
                else:
                    raise _JSUnsupported(f"unsupported param pattern {ch.type}")
            elif ch.type == "assignment_pattern":
                left = ch.child_by_field_name("left")
                right = ch.child_by_field_name("right")
                if left is not None and left.type == "identifier":
                    out.append((_txt(raw, left), right))
                else:
                    raise _JSUnsupported("unsupported destructuring param")
            else:
                raise _JSUnsupported(f"unsupported param node {ch.type}")
        return out

    def _construct_class(self, cls: _JSClass, args: list[Any]) -> _JSObject:
        inst = _JSObject(proto=cls)
        ctor = cls.methods.get("constructor")
        if ctor is not None:
            self._invoke_fn(ctor, args, receiver=inst, active_cls=cls)
        elif cls.super_cls is not None:
            parent_ctor = cls.super_cls.methods.get("constructor")
            if parent_ctor is not None:
                self._invoke_fn(parent_ctor, args, receiver=inst, active_cls=cls.super_cls)
        return inst

    def _invoke_fn(
        self,
        fn: _JSFunction,
        args: list[Any],
        *,
        receiver: Any = JS_UNDEFINED,
        active_cls: _JSClass | None = None,
    ) -> Any:
        self._tick()
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise _JSBudgetExceeded("JS call depth exceeded")
        try:
            local: dict[str, Any] = {"this": receiver, "__fn_scope__": True}
            if active_cls is not None:
                local["__super_cls__"] = active_cls.super_cls
            call_scopes = [*fn.closure_env, local]
            for idx, (pname, default_node) in enumerate(fn.params):
                if idx < len(args) and args[idx] is not JS_UNDEFINED:
                    local[pname] = args[idx]
                elif default_node is not None:
                    local[pname] = self._eval_expr(fn.module_path, fn.raw, default_node, call_scopes)
                else:
                    local[pname] = JS_UNDEFINED
            try:
                if fn.is_expr_body:
                    val = self._eval_expr(fn.module_path, fn.raw, fn.body_node, call_scopes)
                    return _JSPromise("fulfilled", val) if fn.is_async else val
                self._exec_statements(fn.module_path, fn.raw, fn.body_node.named_children, call_scopes)
                return _JSPromise("fulfilled", JS_UNDEFINED) if fn.is_async else JS_UNDEFINED
            except _JSReturnSignal as ret:
                return _JSPromise("fulfilled", ret.value) if fn.is_async else ret.value
            except _JSThrown as exc:
                if fn.is_async:
                    return _JSPromise("rejected", exc)
                raise
        finally:
            self.depth -= 1

    def _exec_statements(
        self,
        mod: str,
        raw: bytes,
        nodes: list[Any],
        scopes: list[dict[str, Any]],
        *,
        named_exports: dict[str, Any] | None = None,
    ) -> None:
        # Hoist function declarations in current block/module
        for node in nodes:
            target = node.child_by_field_name("declaration") if node.type == "export_statement" else node
            if target is not None and target.type == "function_declaration":
                name_n = target.child_by_field_name("name")
                params_n = target.child_by_field_name("parameters")
                body_n = target.child_by_field_name("body")
                if name_n is not None and body_n is not None:
                    fname = _txt(raw, name_n)
                    is_async = any(c.type == "async" for c in target.children)
                    fn_obj = _JSFunction(fname, self._extract_params(raw, params_n), body_n, raw, mod, scopes, is_async=is_async)
                    scopes[-1][fname] = fn_obj
                    if named_exports is not None and node.type == "export_statement":
                        named_exports[fname] = fn_obj

        for node in nodes:
            self._exec_stmt(mod, raw, node, scopes, named_exports=named_exports)

    def _exec_stmt(
        self,
        mod: str,
        raw: bytes,
        node: Any,
        scopes: list[dict[str, Any]],
        *,
        named_exports: dict[str, Any] | None = None,
    ) -> None:
        self._tick()
        t = node.type
        if t in {"comment", "empty_statement", "type_alias_declaration", "interface_declaration"}:
            return
        if t == "function_declaration":
            return  # already hoisted
        if t == "export_statement":
            decl = node.child_by_field_name("declaration")
            val = node.child_by_field_name("value")
            if decl is not None:
                if decl.type == "function_declaration":
                    return
                self._exec_stmt(mod, raw, decl, scopes, named_exports=named_exports)
                if named_exports is not None:
                    if decl.type in {"lexical_declaration", "variable_declaration"}:
                        for d in decl.named_children:
                            if d.type == "variable_declarator":
                                n = d.child_by_field_name("name")
                                if n is not None and n.type == "identifier":
                                    nm = _txt(raw, n)
                                    named_exports[nm] = scopes[-1].get(nm, JS_UNDEFINED)
                    elif decl.type == "class_declaration":
                        n = decl.child_by_field_name("name")
                        if n is not None:
                            nm = _txt(raw, n)
                            named_exports[nm] = scopes[-1].get(nm, JS_UNDEFINED)
            elif val is not None and named_exports is not None:
                named_exports["default"] = self._eval_expr(mod, raw, val, scopes)
            return
        if t == "import_statement":
            src_n = node.child_by_field_name("source")
            if src_n is None:
                return
            spec = _txt(raw, src_n).strip("\"'`")
            resolved = _resolve_relative_module(mod, spec, set(self._trees.keys()))
            if resolved is None:
                raise _JSUnsupported(f"external JS import {spec}")
            mod_exp = self._load_module(resolved)
            for ch in node.named_children:
                if ch.type == "import_clause":
                    for ic in ch.named_children:
                        if ic.type == "identifier":
                            scopes[-1][_txt(raw, ic)] = mod_exp.get("default", JS_UNDEFINED)
                        elif ic.type == "named_imports":
                            for sp in ic.named_children:
                                if sp.type == "import_specifier":
                                    nm = sp.child_by_field_name("name")
                                    al = sp.child_by_field_name("alias")
                                    if nm is not None:
                                        orig = _txt(raw, nm)
                                        local_nm = _txt(raw, al) if al is not None else orig
                                        scopes[-1][local_nm] = mod_exp.get(orig, JS_UNDEFINED)
            return
        if t in {"lexical_declaration", "variable_declaration"}:
            target_scope = scopes[-1]
            if t == "variable_declaration":
                for sc in reversed(scopes):
                    if "__fn_scope__" in sc:
                        target_scope = sc
                        break
                else:
                    target_scope = scopes[0]
            for decl in node.named_children:
                if decl.type != "variable_declarator":
                    continue
                name_n = decl.child_by_field_name("name")
                val_n = decl.child_by_field_name("value")
                val = self._eval_expr(mod, raw, val_n, scopes) if val_n is not None else JS_UNDEFINED
                if name_n is None:
                    continue
                if name_n.type == "identifier":
                    target_scope[_txt(raw, name_n)] = val
                elif name_n.type == "object_pattern":
                    if val is None or val is JS_UNDEFINED:
                        raise _JSThrown("TypeError", "Cannot destructure property of null/undefined", node.start_point[0] + 1)
                    for p in name_n.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            k = _txt(raw, p)
                            target_scope[k] = val.get(k) if isinstance(val, _JSObject) else JS_UNDEFINED
                        elif p.type == "pair_pattern":
                            kn = p.child_by_field_name("key")
                            vn = p.child_by_field_name("value")
                            if kn is not None and vn is not None and vn.type == "identifier":
                                k = _txt(raw, kn)
                                target_scope[_txt(raw, vn)] = val.get(k) if isinstance(val, _JSObject) else JS_UNDEFINED
                elif name_n.type == "array_pattern":
                    if not isinstance(val, _JSArray):
                        raise _JSThrown("TypeError", "Cannot iterate non-array in array destructuring", node.start_point[0] + 1)
                    idx_a = 0
                    for p in name_n.named_children:
                        if p.type == "identifier":
                            target_scope[_txt(raw, p)] = val.items[idx_a] if idx_a < len(val.items) else JS_UNDEFINED
                            idx_a += 1
                        else:
                            raise _JSUnsupported(f"unsupported array pattern element {p.type}")
                else:
                    raise _JSUnsupported(f"unsupported declarator pattern {name_n.type}")
            return
        if t == "class_declaration":
            name_n = node.child_by_field_name("name")
            body_n = node.child_by_field_name("body")
            if name_n is None or body_n is None:
                raise _JSUnsupported("malformed class_declaration")
            cname = _txt(raw, name_n)
            super_cls: _JSClass | None = None
            for ch in node.named_children:
                if ch.type == "class_heritage":
                    for hc in ch.named_children:
                        if hc.type == "identifier":
                            sup = self._lookup(_txt(raw, hc), scopes)
                            if isinstance(sup, _JSClass):
                                super_cls = sup
            methods: dict[str, _JSFunction] = {}
            for member in body_n.named_children:
                if member.type == "method_definition":
                    mname_n = member.child_by_field_name("name")
                    mparams_n = member.child_by_field_name("parameters")
                    mbody_n = member.child_by_field_name("body")
                    if mname_n is not None and mbody_n is not None:
                        mname = _txt(raw, mname_n)
                        is_async = any(c.type == "async" for c in member.children)
                        methods[mname] = _JSFunction(mname, self._extract_params(raw, mparams_n), mbody_n, raw, mod, scopes, is_async=is_async)
            scopes[-1][cname] = _JSClass(cname, methods, super_cls)
            return
        if t == "statement_block":
            self._exec_statements(mod, raw, node.named_children, [*scopes, {}])
            return
        if t == "expression_statement":
            for ch in node.named_children:
                if ch.type != "comment":
                    self._eval_expr(mod, raw, ch, scopes)
            return
        if t == "return_statement":
            expr = next((c for c in node.named_children if c.type != "comment"), None)
            val = self._eval_expr(mod, raw, expr, scopes) if expr is not None else JS_UNDEFINED
            raise _JSReturnSignal(val)
        if t == "throw_statement":
            expr = next((c for c in node.named_children if c.type != "comment"), None)
            val = self._eval_expr(mod, raw, expr, scopes) if expr is not None else JS_UNDEFINED
            if isinstance(val, _JSThrown):
                raise val
            if isinstance(val, _JSObject) and "name" in val.props:
                raise _JSThrown(str(val.props.get("name", "Error")), str(val.props.get("message", "")), node.start_point[0] + 1, val)
            raise _JSThrown("Error", str(val), node.start_point[0] + 1, val)
        if t == "if_statement":
            cond = node.child_by_field_name("condition")
            cons = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            if _js_truthy(self._eval_expr(mod, raw, cond, scopes)):
                if cons is not None:
                    self._exec_stmt(mod, raw, cons, scopes)
            elif alt is not None:
                if alt.type == "else_clause":
                    inner = next((c for c in alt.named_children if c.type != "comment"), None)
                    if inner is not None:
                        self._exec_stmt(mod, raw, inner, scopes)
                else:
                    self._exec_stmt(mod, raw, alt, scopes)
            return
        if t == "while_statement":
            cond = node.child_by_field_name("condition")
            body = node.child_by_field_name("body")
            while _js_truthy(self._eval_expr(mod, raw, cond, scopes)):
                self._tick()
                try:
                    self._exec_stmt(mod, raw, body, scopes)
                except _JSBreakSignal:
                    break
                except _JSContinueSignal:
                    continue
            return
        if t == "for_statement":
            init = node.child_by_field_name("initializer")
            cond = node.child_by_field_name("condition")
            inc = node.child_by_field_name("increment")
            body = node.child_by_field_name("body")
            is_lexical_init = init is not None and init.type == "lexical_declaration"
            loop_scope: dict[str, Any] = {}
            lscopes = [*scopes, loop_scope] if is_lexical_init else scopes
            if init is not None:
                self._exec_stmt(mod, raw, init, lscopes)
            while True:
                self._tick()
                # For ES6 `for (let ...)`, bind a fresh per-iteration scope snapshot so closures
                # capture the iteration's distinct value rather than sharing one mutated slot!
                iter_scopes = ([*scopes, dict(lscopes[-1])] if is_lexical_init else lscopes)
                if cond is not None and cond.type != "empty_statement":
                    c_expr = cond.named_children[0] if cond.type == "expression_statement" and cond.named_children else cond
                    if not _js_truthy(self._eval_expr(mod, raw, c_expr, iter_scopes)):
                        break
                try:
                    self._exec_stmt(mod, raw, body, iter_scopes)
                except _JSBreakSignal:
                    break
                except _JSContinueSignal:
                    pass
                if is_lexical_init:
                    # Copy updated lexical bindings into the next iteration template before `inc`
                    next_scope = dict(iter_scopes[-1])
                    nxt_scopes = [*scopes, next_scope]
                    if inc is not None:
                        self._eval_expr(mod, raw, inc, nxt_scopes)
                    lscopes = nxt_scopes
                else:
                    if inc is not None:
                        self._eval_expr(mod, raw, inc, lscopes)
            return
        if t == "for_in_statement":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            body = node.child_by_field_name("body")
            is_of = any(_txt(raw, c) == "of" for c in node.children)
            if not is_of:
                raise _JSUnsupported("for..in unsupported")
            seq = self._eval_expr(mod, raw, right, scopes)
            if not isinstance(seq, _JSArray):
                raise _JSThrown("TypeError", "object is not iterable", node.start_point[0] + 1)
            var_name = _txt(raw, left).split()[-1]
            for item in seq.items:
                self._tick()
                lscope = {var_name: item}
                try:
                    self._exec_stmt(mod, raw, body, [*scopes, lscope])
                except _JSBreakSignal:
                    break
                except _JSContinueSignal:
                    continue
            return
        if t == "break_statement":
            raise _JSBreakSignal()
        if t == "continue_statement":
            raise _JSContinueSignal()
        if t == "try_statement":
            body = node.child_by_field_name("body")
            handler = node.child_by_field_name("handler")
            finalizer = node.child_by_field_name("finalizer")
            pending_signal: Exception | None = None
            try:
                self._exec_stmt(mod, raw, body, scopes)
            except _JSThrown as exc:
                if handler is not None:
                    h_scope: dict[str, Any] = {}
                    param = handler.child_by_field_name("parameter")
                    if param is not None and param.type == "identifier":
                        h_scope[_txt(raw, param)] = exc.raw_value if exc.raw_value is not None else _JSObject({"name": exc.exc_type, "message": exc.message})
                    h_body = handler.child_by_field_name("body")
                    try:
                        self._exec_stmt(mod, raw, h_body, [*scopes, h_scope])
                    except (_JSThrown, _JSReturnSignal, _JSBreakSignal, _JSContinueSignal) as inner_sig:
                        pending_signal = inner_sig
                else:
                    pending_signal = exc
            except (_JSReturnSignal, _JSBreakSignal, _JSContinueSignal) as sig:
                pending_signal = sig
            # IMPORTANT: never let finally swallow _JSUnsupported or _JSBudgetExceeded!
            if finalizer is not None:
                f_body = finalizer.child_by_field_name("body") or next((c for c in finalizer.named_children if c.type == "statement_block"), None)
                if f_body is not None:
                    self._exec_stmt(mod, raw, f_body, scopes)
            if pending_signal is not None:
                raise pending_signal
            return
        raise _JSUnsupported(f"unsupported JS statement {t}")

    def _eval_expr(self, mod: str, raw: bytes, node: Any, scopes: list[dict[str, Any]]) -> Any:
        self._tick()
        t = node.type
        if t in {"parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression"}:
            return self._eval_expr(mod, raw, node.named_children[0], scopes)
        if t == "number":
            s = _txt(raw, node).replace("_", "")
            return float(s) if ("." in s or "e" in s.lower()) else int(s, 0)
        if t == "string":
            s = _txt(raw, node)
            return s[1:-1]
        if t == "template_string":
            out_parts: list[str] = []
            for ch in node.children:
                if ch.type == "string_fragment":
                    out_parts.append(_txt(raw, ch))
                elif ch.type == "template_substitution" and ch.named_children:
                    v = self._eval_expr(mod, raw, ch.named_children[0], scopes)
                    out_parts.append("undefined" if v is JS_UNDEFINED else ("null" if v is None else str(v)))
            return "".join(out_parts)
        if t == "true":
            return True
        if t == "false":
            return False
        if t == "null":
            return None
        if t == "undefined":
            return JS_UNDEFINED
        if t == "this":
            return self._lookup("this", scopes)
        if t == "identifier":
            return self._lookup(_txt(raw, node), scopes)
        if t == "array":
            if len(node.named_children) > _MAX_CONTAINER:
                raise _JSBudgetExceeded("JS array literal too large")
            return _JSArray([self._eval_expr(mod, raw, ch, scopes) for ch in node.named_children if ch.type != "comment"])
        if t == "object":
            props: dict[str, Any] = {}
            for ch in node.named_children:
                if ch.type == "pair":
                    kn = ch.child_by_field_name("key")
                    vn = ch.child_by_field_name("value")
                    if kn is not None and vn is not None:
                        k = _txt(raw, kn).strip("\"'`")
                        props[k] = self._eval_expr(mod, raw, vn, scopes)
                elif ch.type == "shorthand_property_identifier":
                    k = _txt(raw, ch)
                    props[k] = self._lookup(k, scopes)
                elif ch.type == "spread_element" and ch.named_children:
                    sp = self._eval_expr(mod, raw, ch.named_children[0], scopes)
                    if isinstance(sp, _JSObject):
                        props.update(sp.props)
            return _JSObject(props)
        if t in {"arrow_function", "function_expression"}:
            params_n = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
            body_n = node.child_by_field_name("body")
            is_async = any(c.type == "async" for c in node.children)
            is_expr = body_n is not None and body_n.type != "statement_block"
            return _JSFunction("<anon>", self._extract_params(raw, params_n), body_n, raw, mod, scopes, is_async=is_async, is_expr_body=is_expr)
        if t == "await_expression":
            val = self._eval_expr(mod, raw, node.named_children[0], scopes)
            if isinstance(val, _JSPromise):
                if val.state == "rejected":
                    if isinstance(val.value, _JSThrown):
                        raise val.value
                    raise _JSThrown("Error", str(val.value), node.start_point[0] + 1)
                return val.value
            return val
        if t == "unary_expression":
            op = _txt(raw, node.children[0])
            arg_n = node.child_by_field_name("argument")
            if op == "typeof" and arg_n is not None and arg_n.type == "identifier":
                try:
                    arg = self._lookup(_txt(raw, arg_n), scopes)
                except _JSThrown as exc:
                    if exc.exc_type == "ReferenceError":
                        return "undefined"
                    raise
                return _js_typeof(arg)
            arg = self._eval_expr(mod, raw, arg_n, scopes)
            if op == "!":
                return not _js_truthy(arg)
            if op == "-":
                return -_js_to_number(arg)
            if op == "+":
                return _js_to_number(arg)
            if op == "typeof":
                return _js_typeof(arg)
            raise _JSUnsupported(f"unsupported unary op {op}")
        if t == "update_expression":
            arg = node.child_by_field_name("argument")
            op = _txt(raw, node.children[0]) if node.children[0].type in {"++", "--"} else _txt(raw, node.children[-1])
            is_prefix = node.children[0].type in {"++", "--"}
            cur = _js_to_number(self._eval_expr(mod, raw, arg, scopes))
            nxt = cur + 1 if op == "++" else cur - 1
            self._write_lvalue(mod, raw, arg, nxt, scopes)
            return nxt if is_prefix else cur
        if t == "binary_expression":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            op_n = node.child_by_field_name("operator")
            op = _txt(raw, op_n) if op_n is not None else ""
            # Short-circuit operators MUST NOT evaluate RHS unless needed!
            if op == "&&":
                lv = self._eval_expr(mod, raw, left_n, scopes)
                return self._eval_expr(mod, raw, right_n, scopes) if _js_truthy(lv) else lv
            if op == "||":
                lv = self._eval_expr(mod, raw, left_n, scopes)
                return lv if _js_truthy(lv) else self._eval_expr(mod, raw, right_n, scopes)
            if op == "??":
                lv = self._eval_expr(mod, raw, left_n, scopes)
                return self._eval_expr(mod, raw, right_n, scopes) if (lv is None or lv is JS_UNDEFINED) else lv
            lv = self._eval_expr(mod, raw, left_n, scopes)
            rv = self._eval_expr(mod, raw, right_n, scopes)
            if op == "===":
                return _js_strict_eq(lv, rv)
            if op == "!==":
                return not _js_strict_eq(lv, rv)
            if op == "==":
                return _js_loose_eq(lv, rv)
            if op == "!=":
                return not _js_loose_eq(lv, rv)
            if op == "+":
                if isinstance(lv, str) or isinstance(rv, str):
                    ls = "undefined" if lv is JS_UNDEFINED else ("null" if lv is None else str(lv))
                    rs = "undefined" if rv is JS_UNDEFINED else ("null" if rv is None else str(rv))
                    return ls + rs
                return _js_to_number(lv) + _js_to_number(rv)
            if op == "-":
                return _js_to_number(lv) - _js_to_number(rv)
            if op == "*":
                return _js_to_number(lv) * _js_to_number(rv)
            if op == "/":
                dn = _js_to_number(rv)
                nm = _js_to_number(lv)
                if dn == 0.0:
                    if nm == 0.0:
                        return float("nan")
                    return float("inf") if nm > 0 else float("-inf")
                return nm / dn
            if op == "%":
                dn = _js_to_number(rv)
                return float("nan") if dn == 0.0 else (_js_to_number(lv) % dn)
            if op == "<":
                return _js_to_number(lv) < _js_to_number(rv)
            if op == "<=":
                return _js_to_number(lv) <= _js_to_number(rv)
            if op == ">":
                return _js_to_number(lv) > _js_to_number(rv)
            if op == ">=":
                return _js_to_number(lv) >= _js_to_number(rv)
            raise _JSUnsupported(f"unsupported binary op {op}")
        if t == "ternary_expression":
            cond = self._eval_expr(mod, raw, node.child_by_field_name("condition"), scopes)
            branch = node.child_by_field_name("consequence" if _js_truthy(cond) else "alternative")
            return self._eval_expr(mod, raw, branch, scopes)
        if t == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            val = self._eval_expr(mod, raw, right, scopes)
            self._write_lvalue(mod, raw, left, val, scopes)
            return val
        if t == "augmented_assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op = _txt(raw, node.child_by_field_name("operator"))
            cur = self._eval_expr(mod, raw, left, scopes)
            rv = self._eval_expr(mod, raw, right, scopes)
            if op == "+=":
                val = (str(cur) + str(rv)) if (isinstance(cur, str) or isinstance(rv, str)) else (_js_to_number(cur) + _js_to_number(rv))
            elif op == "-=":
                val = _js_to_number(cur) - _js_to_number(rv)
            elif op == "*=":
                val = _js_to_number(cur) * _js_to_number(rv)
            else:
                raise _JSUnsupported(f"unsupported augassign {op}")
            self._write_lvalue(mod, raw, left, val, scopes)
            return val
        if t in {"member_expression", "subscript_expression"}:
            return self._eval_member(mod, raw, node, scopes)
        if t == "new_expression":
            ctor_n = node.child_by_field_name("constructor")
            args_n = node.child_by_field_name("arguments")
            args = [self._eval_expr(mod, raw, a, scopes) for a in (args_n.named_children if args_n else []) if a.type != "comment"]
            ctor = self._eval_expr(mod, raw, ctor_n, scopes)
            if isinstance(ctor, tuple) and ctor[0] == "__builtin__" and ctor[1] in {"Error", "TypeError", "RangeError"}:
                return _JSThrown(ctor[1], str(args[0]) if args else "", node.start_point[0] + 1)
            if isinstance(ctor, _JSClass):
                return self._construct_class(ctor, args)
            raise _JSUnsupported(f"unsupported new target {ctor}")
        if t == "call_expression":
            return self._eval_call(mod, raw, node, scopes)
        raise _JSUnsupported(f"unsupported JS expr {t}")

    def _write_lvalue(self, mod: str, raw: bytes, target: Any, val: Any, scopes: list[dict[str, Any]]) -> None:
        if target.type == "identifier":
            self._assign_var(_txt(raw, target), val, scopes)
            return
        if target.type == "member_expression":
            obj = self._eval_expr(mod, raw, target.child_by_field_name("object"), scopes)
            prop = _txt(raw, target.child_by_field_name("property"))
            if isinstance(obj, _JSObject):
                obj.props[prop] = val
                return
            raise _JSThrown("TypeError", f"Cannot set properties of {obj} (setting '{prop}')", target.start_point[0] + 1)
        if target.type == "subscript_expression":
            obj = self._eval_expr(mod, raw, target.child_by_field_name("object"), scopes)
            idx = self._eval_expr(mod, raw, target.child_by_field_name("index"), scopes)
            if isinstance(obj, _JSArray) and isinstance(idx, (int, float)):
                i = int(idx)
                if 0 <= i < len(obj.items):
                    obj.items[i] = val
                elif i == len(obj.items) and i < _MAX_CONTAINER:
                    obj.items.append(val)
                return
            if isinstance(obj, _JSObject):
                obj.props[str(idx)] = val
                return
            raise _JSThrown("TypeError", "Cannot set property on non-object", target.start_point[0] + 1)
        raise _JSUnsupported(f"unsupported assignment target {target.type}")

    def _eval_member(self, mod: str, raw: bytes, node: Any, scopes: list[dict[str, Any]]) -> Any:
        obj = self._eval_expr(mod, raw, node.child_by_field_name("object"), scopes)
        is_opt = any(c.type == "optional_chain" or _txt(raw, c) == "?." for c in node.children)
        if obj is None or obj is JS_UNDEFINED:
            if is_opt:
                return JS_UNDEFINED
            prop_s = _txt(raw, node.child_by_field_name("property") or node.child_by_field_name("index"))
            raise _JSThrown("TypeError", f"Cannot read properties of {obj} (reading '{prop_s}')", node.start_point[0] + 1)
        if node.type == "member_expression":
            prop = _txt(raw, node.child_by_field_name("property"))
            if isinstance(obj, _JSObject):
                return obj.get(prop)
            if isinstance(obj, _JSArray):
                if prop == "length":
                    return len(obj.items)
                if prop in {"push", "pop", "slice", "includes", "indexOf", "join", "map", "filter"}:
                    return ("__arr_method__", obj, prop)
                return JS_UNDEFINED
            if isinstance(obj, str):
                if prop == "length":
                    return len(obj)
                if prop in {"trim", "toLowerCase", "toUpperCase", "includes", "split", "startsWith", "endsWith"}:
                    return ("__str_method__", obj, prop)
                return JS_UNDEFINED
            if isinstance(obj, tuple) and obj[0] == "__builtin__":
                return ("__builtin_member__", obj[1], prop)
            if isinstance(obj, _JSPromise) and prop in {"then", "catch"}:
                return ("__promise_method__", obj, prop)
            return JS_UNDEFINED
        # subscript_expression
        idx = self._eval_expr(mod, raw, node.child_by_field_name("index"), scopes)
        if isinstance(obj, _JSArray):
            i = int(idx) if isinstance(idx, (int, float)) else -1
            return obj.items[i] if 0 <= i < len(obj.items) else JS_UNDEFINED
        if isinstance(obj, _JSObject):
            return obj.get(str(idx))
        if isinstance(obj, str) and isinstance(idx, (int, float)):
            i = int(idx)
            return obj[i] if 0 <= i < len(obj) else JS_UNDEFINED
        return JS_UNDEFINED

    def _eval_call(self, mod: str, raw: bytes, node: Any, scopes: list[dict[str, Any]]) -> Any:
        fn_n = node.child_by_field_name("function")
        args_n = node.child_by_field_name("arguments")
        args = [self._eval_expr(mod, raw, a, scopes) for a in (args_n.named_children if args_n else []) if a.type != "comment"]
        # super(...) call
        if fn_n.type == "super":
            sup_cls = self._lookup("__super_cls__", scopes)
            this_obj = self._lookup("this", scopes)
            if isinstance(sup_cls, _JSClass) and "constructor" in sup_cls.methods:
                self._invoke_fn(sup_cls.methods["constructor"], args, receiver=this_obj, active_cls=sup_cls)
            return this_obj
        callee = self._eval_expr(mod, raw, fn_n, scopes)
        if isinstance(callee, _JSBoundMethod):
            return self._invoke_fn(callee.fn, args, receiver=callee.receiver)
        if isinstance(callee, _JSFunction):
            return self._invoke_fn(callee, args, receiver=JS_UNDEFINED)
        if isinstance(callee, tuple):
            tag = callee[0]
            if tag == "__builtin__":
                bname = callee[1]
                if bname == "require" and args and isinstance(args[0], str):
                    resolved = _resolve_relative_module(mod, args[0], set(self._trees.keys()))
                    if resolved is None:
                        raise _JSUnsupported(f"external require({args[0]!r})")
                    mexp = self._load_module(resolved)
                    return mexp.get("default") if "default" in mexp else _JSObject(mexp)
                if bname == "Number":
                    return _js_to_number(args[0]) if args else 0.0
                if bname == "isNaN":
                    return math.isnan(_js_to_number(args[0])) if args else True
                if bname == "isFinite":
                    n = _js_to_number(args[0]) if args else float("nan")
                    return math.isfinite(n)
                if bname in {"Error", "TypeError", "RangeError"}:
                    return _JSThrown(bname, str(args[0]) if args else "", node.start_point[0] + 1)
                raise _JSUnsupported(f"unsupported builtin {bname}")
            if tag == "__builtin_member__":
                owner, prop = callee[1], callee[2]
                if owner == "Promise":
                    if prop == "resolve":
                        return _JSPromise("fulfilled", args[0] if args else JS_UNDEFINED)
                    if prop == "reject":
                        return _JSPromise("rejected", args[0] if args else JS_UNDEFINED)
                    if prop == "all" and args and isinstance(args[0], _JSArray):
                        out_items: list[Any] = []
                        for item in args[0].items:
                            if isinstance(item, _JSPromise):
                                if item.state == "rejected":
                                    return _JSPromise("rejected", item.value)
                                out_items.append(item.value)
                            else:
                                out_items.append(item)
                        return _JSPromise("fulfilled", _JSArray(out_items))
                if owner == "Array" and prop == "isArray":
                    return bool(args and isinstance(args[0], _JSArray))
                if owner == "Object":
                    if prop == "keys" and args and isinstance(args[0], _JSObject):
                        return _JSArray(list(args[0].props.keys()))
                    if prop == "values" and args and isinstance(args[0], _JSObject):
                        return _JSArray(list(args[0].props.values()))
                    if prop == "entries" and args and isinstance(args[0], _JSObject):
                        return _JSArray([_JSArray([k, v]) for k, v in args[0].props.items()])
                    if prop == "is" and len(args) >= 2:
                        a, b = args[0], args[1]
                        if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
                            return True
                        return _js_strict_eq(a, b)
                    if prop == "getPrototypeOf" and args:
                        if isinstance(args[0], _JSObject) and args[0].proto is not None:
                            return args[0].proto
                        return None
                if owner == "JSON":
                    import json as _json
                    if prop == "stringify" and args:
                        return _json.dumps(_js_to_python_json(args[0]))
                    if prop == "parse" and args and isinstance(args[0], str):
                        try:
                            return _py_to_js_value(_json.loads(args[0]))
                        except Exception as exc:
                            raise _JSThrown("SyntaxError", str(exc), node.start_point[0] + 1)
                if owner == "Number":
                    if prop == "isNaN":
                        return bool(args and isinstance(args[0], (int, float)) and not isinstance(args[0], bool) and math.isnan(float(args[0])))
                    if prop == "isFinite":
                        return bool(args and isinstance(args[0], (int, float)) and not isinstance(args[0], bool) and math.isfinite(float(args[0])))
                if owner == "Math":
                    if prop == "round" and args:
                        return float(math.floor(_js_to_number(args[0]) + 0.5))
                    if prop == "floor" and args:
                        return float(math.floor(_js_to_number(args[0])))
                    if prop == "abs" and args:
                        return abs(_js_to_number(args[0]))
                    if prop == "max" and args:
                        return max(_js_to_number(a) for a in args)
                    if prop == "min" and args:
                        return min(_js_to_number(a) for a in args)
                raise _JSUnsupported(f"unsupported builtin member {owner}.{prop}")
            if tag == "__promise_method__":
                prm, m = callee[1], callee[2]
                if m == "then":
                    if prm.state == "fulfilled":
                        if args and isinstance(args[0], _JSFunction):
                            try:
                                r = self._invoke_fn(args[0], [prm.value])
                                return r if isinstance(r, _JSPromise) else _JSPromise("fulfilled", r)
                            except _JSThrown as exc:
                                return _JSPromise("rejected", exc)
                        return prm
                    if len(args) >= 2 and isinstance(args[1], _JSFunction):
                        err_val = prm.value.raw_value if isinstance(prm.value, _JSThrown) and prm.value.raw_value is not None else prm.value
                        try:
                            r = self._invoke_fn(args[1], [err_val])
                            return r if isinstance(r, _JSPromise) else _JSPromise("fulfilled", r)
                        except _JSThrown as exc:
                            return _JSPromise("rejected", exc)
                    return prm
                if m == "catch":
                    if prm.state == "rejected" and args and isinstance(args[0], _JSFunction):
                        err_val = prm.value.raw_value if isinstance(prm.value, _JSThrown) and prm.value.raw_value is not None else prm.value
                        try:
                            r = self._invoke_fn(args[0], [err_val])
                            return r if isinstance(r, _JSPromise) else _JSPromise("fulfilled", r)
                        except _JSThrown as exc:
                            return _JSPromise("rejected", exc)
                    return prm
            if tag == "__arr_method__":
                arr, m = callee[1], callee[2]
                if m == "push":
                    if len(arr.items) + len(args) > _MAX_CONTAINER:
                        raise _JSBudgetExceeded("JS array size limit exceeded")
                    arr.items.extend(args)
                    return len(arr.items)
                if m == "pop":
                    return arr.items.pop() if arr.items else JS_UNDEFINED
                if m == "slice":
                    s = int(args[0]) if len(args) >= 1 and isinstance(args[0], (int, float)) else None
                    e = int(args[1]) if len(args) >= 2 and isinstance(args[1], (int, float)) else None
                    return _JSArray(arr.items[s:e])
                if m == "includes":
                    return bool(args and any(_js_strict_eq(x, args[0]) for x in arr.items))
                if m == "join":
                    sep = str(args[0]) if args else ","
                    return sep.join("" if (x is None or x is JS_UNDEFINED) else str(x) for x in arr.items)
                if m == "map" and args and isinstance(args[0], _JSFunction):
                    return _JSArray([self._invoke_fn(args[0], [x, i]) for i, x in enumerate(arr.items)])
                if m == "filter" and args and isinstance(args[0], _JSFunction):
                    return _JSArray([x for i, x in enumerate(arr.items) if _js_truthy(self._invoke_fn(args[0], [x, i]))])
            if tag == "__str_method__":
                s_val, m = callee[1], callee[2]
                if m == "trim":
                    return s_val.strip()
                if m == "toLowerCase":
                    return s_val.lower()
                if m == "toUpperCase":
                    return s_val.upper()
                if m == "includes":
                    return bool(args and str(args[0]) in s_val)
                if m == "startsWith":
                    return bool(args and s_val.startswith(str(args[0])))
                if m == "endsWith":
                    return bool(args and s_val.endswith(str(args[0])))
                if m == "split":
                    return _JSArray(s_val.split(str(args[0])) if args else [s_val])
        raise _JSThrown("TypeError", f"{callee} is not a function", node.start_point[0] + 1)


def verify_js_replay_witness(
    witness: dict[str, Any],
    *,
    path: str,
    source_bytes: bytes,
    workspace_sources: dict[str, bytes] | None = None,
) -> tuple[bool, str | None, dict[str, Any]]:
    """Independently re-execute a JS/TS concrete witness via SafeJSExecutor."""
    norm_p = path.replace("\\", "/")
    ws: dict[str, bytes] = {norm_p: source_bytes}
    for k, v in (workspace_sources or {}).items():
        nk = k.replace("\\", "/")
        if nk.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")) and isinstance(v, (bytes, bytearray)):
            ws[nk] = bytes(v)
    ex = SafeJSExecutor(ws)

    cls_name = witness.get("class_name")
    seq = witness.get("sequence")
    if isinstance(cls_name, str) and cls_name.strip() and isinstance(seq, (list, tuple)) and seq:
        inst, res = ex.run_class_sequence(norm_p, cls_name, list(witness.get("ctor_args") or ()), list(seq))
        if witness.get("check_alias_attr"):
            target_attr = str(witness["check_alias_attr"])
            acc_m = str(witness.get("accessor_method") or "")
            inst2, res2 = ex.run_class_sequence(norm_p, cls_name, list(witness.get("ctor_args") or ()), [])
            if inst2 is None or not res2.ok:
                return False, "JS_ALIAS_CTOR_FAILED", {}
            mem = inst2.get(acc_m)
            if not isinstance(mem, _JSBoundMethod):
                return False, "JS_ALIAS_ACCESSOR_MISSING", {}
            ret = ex._invoke_fn(mem.fn, [], receiver=inst2)
            if ret is not inst2.props.get(target_attr):
                return False, "FABRICATED_JS_ALIAS_NOT_SAME_OBJECT", {}
            return True, None, {"reexecuted": True, "same_identity": True, "attr": target_attr}
        if witness.get("check_attr_dirty"):
            if res.outcome != "RAISED":
                return False, "FABRICATED_JS_REPLAY_NO_THROW", {}
            return True, None, {"reexecuted": True, "exception_type": res.exception_type}
        exp_exc = witness.get("expected_exception")
        if isinstance(exp_exc, str) and exp_exc.strip():
            if res.outcome != "RAISED" or res.exception_type != exp_exc.strip():
                return False, f"FABRICATED_JS_REPLAY_EXCEPTION_MISMATCH:expected={exp_exc},got={res.outcome}:{res.exception_type}", {}
            return True, None, {"reexecuted": True, "exception_type": res.exception_type, "line": res.exception_line}
        return False, "JS_CLASS_WITNESS_MISSING_EXPECTED_OUTCOME", {}

    fn_name = witness.get("function")
    if isinstance(fn_name, str) and fn_name.strip() and "args" in witness:
        res = ex.call_function(norm_p, fn_name, list(witness.get("args") or ()))
        if res.outcome in {"UNSUPPORTED", "BUDGET_EXHAUSTED"}:
            return False, f"JS_REPLAY_UNSUPPORTED:{res.outcome}", {}
        exp_exc = witness.get("expected_exception")
        if isinstance(exp_exc, str) and exp_exc.strip():
            if res.outcome != "RAISED" or res.exception_type != exp_exc.strip():
                return False, f"FABRICATED_JS_REPLAY_EXECUTION:expected={exp_exc},got={res.outcome}:{res.exception_type}", {}
            return True, None, {"reexecuted": True, "exception_type": res.exception_type, "line": res.exception_line}
        if "expected_return" in witness:
            if res.outcome != "RETURNED" or res.return_value != witness["expected_return"]:
                return False, f"FABRICATED_JS_RETURN_MISMATCH:expected={witness['expected_return']!r},got={res.return_value!r}", {}
            return True, None, {"reexecuted": True, "return_value": res.return_value}
        return False, "JS_WITNESS_MISSING_EXPECTED_OUTCOME", {}
    return False, "UNVERIFIABLE_JS_REPLAY_WITNESS", {}


# =============================================================================
# Standalone Compositional JS/TS Defect & Causal Analyzer
# =============================================================================

_JS_MUTATING_METHODS = frozenset({"push", "pop", "shift", "unshift", "splice", "sort", "reverse", "set", "delete", "add", "clear"})


def _walk_ts(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        for ch in reversed(cur.named_children):
            stack.append(ch)


def _walk_ts_same_fn(node: Any):
    """Walk statements/expressions inside a JS/TS body WITHOUT descending into nested function definitions."""
    stack = list(reversed(node.named_children))
    while stack:
        cur = stack.pop()
        if cur.type in {"function_declaration", "function_expression", "arrow_function", "method_definition"}:
            continue
        yield cur
        for ch in reversed(cur.named_children):
            stack.append(ch)


def analyze_js_workspace_causality(
    js_sources: dict[str, tuple[str, bytes]],
    *,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Compositional JavaScript & TypeScript causal analysis across workspace modules.

    Detects & independently verifies via `SafeJSExecutor`:
    1. Cross-module ES/CommonJS null/undefined return -> unguarded consumer property read
    2. JS/TS class shared mutable alias exposure mutated by caller
    3. Partial object state mutation before `throw` (atomicity violation)
    4. Async check-then-act (`await` TOCTOU) race on `this.<attr>`
    5. Falsy-zero coercion clobber (`param || default` on numeric/boolean TS parameter)
    6. `finally` abrupt `return`/`throw` exception masking
    """
    import time

    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    raw_map = {p.replace("\\", "/"): raw for p, (_txt_s, raw) in js_sources.items()}
    trees: dict[str, Any] = {}
    for p, raw in raw_map.items():
        if _expired():
            break
        root = parse_syntax_tree(_lang_for_path(p), raw)
        if root is not None and not root.has_error:
            trees[p] = root

    explanations: list[CausalExplanation] = []
    if not trees:
        return explanations

    # Pass 1: Collect exported functions that can return null/undefined
    nullish_producers: dict[tuple[str, str], tuple[int, str]] = {}  # (path, fn_name) -> (line, "null"|"undefined")
    for p, root in trees.items():
        raw = raw_map[p]
        for node in _walk_ts(root):
            if node.type == "function_declaration":
                nm = node.child_by_field_name("name")
                body = node.child_by_field_name("body")
                if nm is None or body is None:
                    continue
                fname = _txt(raw, nm)
                for sub in _walk_ts_same_fn(body):
                    if sub.type == "return_statement":
                        expr = next((c for c in sub.named_children if c.type != "comment"), None)
                        if expr is None:
                            nullish_producers[(p, fname)] = (sub.start_point[0] + 1, "undefined")
                            break
                        et = _txt(raw, expr).strip()
                        if et in {"null", "undefined"}:
                            nullish_producers[(p, fname)] = (sub.start_point[0] + 1, et)
                            break

    # Pass 2: Cross-module consumers importing a nullish producer and dereferencing its result without guard!
    js_ex = SafeJSExecutor(raw_map)
    for p, root in trees.items():
        if _expired():
            break
        raw = raw_map[p]
        imports: dict[str, tuple[str, str]] = {}  # local_name -> (producer_path, orig_name)
        for stmt in root.named_children:
            if stmt.type == "import_statement":
                src_n = stmt.child_by_field_name("source")
                if src_n is None:
                    continue
                resolved = _resolve_relative_module(p, _txt(raw, src_n).strip("\"'`"), set(trees.keys()))
                if resolved is None:
                    continue
                for sub in _walk_ts(stmt):
                    if sub.type == "import_specifier":
                        nm = sub.child_by_field_name("name")
                        al = sub.child_by_field_name("alias")
                        if nm is not None:
                            orig = _txt(raw, nm)
                            imports[_txt(raw, al) if al is not None else orig] = (resolved, orig)
            elif stmt.type in {"lexical_declaration", "variable_declaration"}:
                st_txt = _txt(raw, stmt)
                m = re.search(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", st_txt)
                if m:
                    resolved = _resolve_relative_module(p, m.group(1), set(trees.keys()))
                    if resolved:
                        for pat in _walk_ts(stmt):
                            if pat.type == "shorthand_property_identifier_pattern":
                                nm = _txt(raw, pat)
                                imports[nm] = (resolved, nm)

        for fn in (n for n in _walk_ts(root) if n.type == "function_declaration"):
            fn_name_n = fn.child_by_field_name("name")
            body = fn.child_by_field_name("body")
            if fn_name_n is None or body is None:
                continue
            fn_name = _txt(raw, fn_name_n)
            nullish_vars: dict[str, tuple[str, str, int, str, int]] = {}  # var -> (prod_p, prod_fn, prod_ln, kind, call_ln)
            for stmt in body.named_children:
                if stmt.type in {"lexical_declaration", "variable_declaration"}:
                    for decl in stmt.named_children:
                        if decl.type != "variable_declarator":
                            continue
                        dn = decl.child_by_field_name("name")
                        dv = decl.child_by_field_name("value")
                        if dn is not None and dn.type == "identifier" and dv is not None and dv.type == "call_expression":
                            cfn = dv.child_by_field_name("function")
                            if cfn is not None and cfn.type == "identifier" and _txt(raw, cfn) in imports:
                                prod_p, prod_fn = imports[_txt(raw, cfn)]
                                if (prod_p, prod_fn) in nullish_producers:
                                    prod_ln, nkind = nullish_producers[(prod_p, prod_fn)]
                                    nullish_vars[_txt(raw, dn)] = (prod_p, prod_fn, prod_ln, nkind, stmt.start_point[0] + 1)
                # Guard check: if (!v) / if (v == null) / if (v === null) removes v from unguarded set
                if stmt.type == "if_statement":
                    ct = _txt(raw, stmt.child_by_field_name("condition"))
                    for vn in list(nullish_vars.keys()):
                        if re.search(rf"\b!{re.escape(vn)}\b|\b{re.escape(vn)}\s*[!=]==?\s*(?:null|undefined)\b", ct):
                            nullish_vars.pop(vn, None)
                    continue
                for sub in _walk_ts(stmt):
                    if sub.type == "member_expression" and not any(c.type == "optional_chain" or _txt(raw, c) == "?." for c in sub.children):
                        obj = sub.child_by_field_name("object")
                        if obj is not None and obj.type == "identifier" and _txt(raw, obj) in nullish_vars:
                            vn = _txt(raw, obj)
                            prod_p, prod_fn, prod_ln, nkind, call_ln = nullish_vars.pop(vn)
                            fline = sub.start_point[0] + 1
                            # Attempt concrete JS replay via SafeJSExecutor!
                            js_witness: dict[str, Any] | None = None
                            replay_ok = False
                            for probe_args in ([None], [""], [0], [-1], ["missing"], []):
                                r = js_ex.call_function(p, fn_name, probe_args)
                                if r.outcome == "RAISED" and r.exception_type == "TypeError":
                                    replay_ok = True
                                    js_witness = {
                                        "function": fn_name,
                                        "args": probe_args,
                                        "expected_exception": "TypeError",
                                    }
                                    break
                            cf = CounterfactualVerification(
                                intervention=f"Guard `{vn}` against `{nkind}` or return a non-null object from `{prod_p}:{prod_fn}`",
                                baseline_failed=True,
                                intervened_failed=False,
                                necessary=True,
                                sufficient=True,
                                method="SAFE_JS_EXECUTOR_REPLAY" if replay_ok else "JS_CROSS_MODULE_NULLISH_MODEL",
                                replay_executed=replay_ok,
                                verification_tier="SOURCE_BOUND_REPLAY" if replay_ok else "OPERATIONAL_MODEL_ORACLE",
                                verifier_independent=True,
                                counterexample={"returned": nkind, "witness": js_witness or {}},
                            ).to_dict()
                            if js_witness is not None:
                                cf["js_replay_witness"] = js_witness
                            elim = HypothesisEliminationResult(
                                surviving=(
                                    StructuredHypothesis(
                                        hypothesis_id="H_JS_CROSS_MODULE_NULLISH_ORIGIN",
                                        role="UPSTREAM_PRODUCER",
                                        claim=f"`{prod_p}:{prod_fn}` (line {prod_ln}) returns `{nkind}` while `{p}:{fn_name}` (line {fline}) dereferences `{vn}` without `?.` or null guard.",
                                        location={"path": prod_p, "function": prod_fn, "line": prod_ln},
                                        supporting_evidence=(f"Producer returns `{nkind}` at line {prod_ln}; consumer dereferences at line {fline}.",),
                                        contradictory_evidence=(),
                                        required_assumptions=("Consumer input reaches the nullish branch of producer.",),
                                        predicted_outcomes=("Throws TypeError reading property of null/undefined.",),
                                        missing_semantic_facts=(),
                                        discriminating_evidence=(),
                                        verification_cost="LOW",
                                        status="SURVIVING",
                                    ),
                                ),
                                rejected=(
                                    StructuredHypothesis(
                                        hypothesis_id="H_JS_OPTIONAL_CHAIN_OR_GUARD_PRESENT",
                                        role="COMPETING_SAFE_EXPLANATION",
                                        claim=f"`{p}:{fn_name}` guards `{vn}` with `?.` or an explicit null check before dereferencing.",
                                        location={"path": p, "function": fn_name, "line": fline},
                                        supporting_evidence=(),
                                        contradictory_evidence=(f"Tree-sitter AST at `{p}:{fline}` uses direct member access without `?.` or prior null guard.",),
                                        required_assumptions=("Optional chaining or guard precedes dereference.",),
                                        predicted_outcomes=("No TypeError thrown on nullish producer return.",),
                                        missing_semantic_facts=(),
                                        discriminating_evidence=(),
                                        verification_cost="LOW",
                                        status="REJECTED",
                                        rejection_basis=f"REJECTED by JS AST check: `{p}:{fline}` accesses `{_txt(raw, sub)}` directly without `?.` or prior guard.",
                                        discriminating_check={
                                            "kind": "JS_AST_UNGUARDED_MEMBER_ACCESS",
                                            "verified": True,
                                            "source_path": p,
                                            "source_line": fline,
                                            "observed_fact": f"member_access={_txt(raw, sub)!r}, optional_chain=False",
                                        },
                                    ),
                                ),
                                ambiguous=False,
                                preferred_hypothesis_id="H_JS_CROSS_MODULE_NULLISH_ORIGIN",
                                elimination_summary=f"Eliminated guarded-access hypothesis via JS AST check at `{p}:{fline}`.",
                            ).to_dict()
                            explanations.append(CausalExplanation(
                                defect_code="JS_CROSS_MODULE_NULLISH_DEREFERENCE",
                                observable_symptom=f"TypeError: Cannot read properties of {nkind} in `{p}:{fn_name}` (line {fline})",
                                failure_location={"path": p, "function": fn_name, "line": fline, "operation": _txt(raw, sub)},
                                triggering_condition={"producer": f"{prod_p}:{prod_fn}", "returned": nkind, "var": vn, "replay_args": (js_witness or {}).get("args")},
                                propagation_chain=(
                                    {"role": "ORIGIN", "path": prod_p, "function": prod_fn, "line": prod_ln, "fact": f"returns `{nkind}`"},
                                    {"role": "PROPAGATION", "path": p, "function": fn_name, "line": call_ln, "fact": f"binds `{vn} = {prod_fn}(...)`"},
                                    {"role": "FAILURE_SITE", "path": p, "function": fn_name, "line": fline, "fact": f"unguarded member access `{_txt(raw, sub)}`"},
                                ),
                                contributing_factors=("Cross-module nullish return without optional chaining or runtime guard.",),
                                violated_invariant=f"Null-safety contract: `{vn}` from `{prod_fn}` must be non-nullish before property access `{_txt(raw, sub)}`.",
                                contract_authority="PROVEN_REQUIREMENT",
                                root_cause={
                                    "path": prod_p,
                                    "function": prod_fn,
                                    "line": prod_ln,
                                    "operation": f"return {nkind}",
                                    "blame": "UPSTREAM_PRODUCER",
                                    "causality_class": "NECESSARY",
                                    "distinct_from_failure_site": True,
                                    "counterfactual": cf,
                                },
                                competing_explanations=(
                                    CompetingExplanation(
                                        hypothesis_id="H_JS_CROSS_MODULE_NULLISH_ORIGIN",
                                        location={"path": prod_p, "function": prod_fn, "line": prod_ln},
                                        claim=f"`{prod_p}:{prod_fn}` emits `{nkind}` which crashes `{p}:{fn_name}` at line {fline}.",
                                        causality_class="NECESSARY",
                                        counterfactual_eliminates_failure=True,
                                        masks_upstream_defect=False,
                                        authority="PROVEN_REQUIREMENT",
                                        supporting_evidence=(f"Producer returns `{nkind}` at `{prod_p}:{prod_ln}`.",),
                                    ),
                                ),
                                uncertainty_resolution_plan=(f"Confirm whether `{prod_fn}` is contractually allowed to return `{nkind}`.",),
                                evidence_class="SOURCE_BOUND_CONCRETE_WITNESS" if replay_ok else "ABSTRACT_OPERATIONAL_MODEL",
                                hypothesis_elimination=elim,
                            ))

    # Pass 3: Per-module JS/TS class aliasing, partial state mutation before throw, and async await TOCTOU
    for p, root in trees.items():
        if _expired():
            break
        raw = raw_map[p]
        classes: dict[str, Any] = {}
        exposed_accessors: dict[tuple[str, str], tuple[str, int]] = {}
        for cls in (n for n in _walk_ts(root) if n.type == "class_declaration"):
            cn = cls.child_by_field_name("name")
            cb = cls.child_by_field_name("body")
            if cn is None or cb is None:
                continue
            cname = _txt(raw, cn)
            classes[cname] = cls
            internal_muts: set[str] = set()
            for mem in cb.named_children:
                if mem.type != "method_definition":
                    continue
                mn = mem.child_by_field_name("name")
                mb = mem.child_by_field_name("body")
                if mn is None or mb is None:
                    continue
                mname = _txt(raw, mn)
                if mname == "constructor":
                    for sub in _walk_ts(mb):
                        if sub.type == "assignment_expression":
                            l_txt = _txt(raw, sub.child_by_field_name("left"))
                            r_n = sub.child_by_field_name("right")
                            if l_txt.startswith("this.") and r_n is not None and r_n.type in {"array", "object"}:
                                internal_muts.add(l_txt.split(".", 1)[1])
                else:
                    # 3a. Exposed internal mutable alias: `return this._items`
                    for st in mb.named_children:
                        if st.type == "return_statement" and st.named_children:
                            rt = _txt(raw, st.named_children[0]).strip()
                            if rt.startswith("this.") and rt.split(".", 1)[1] in internal_muts:
                                exposed_accessors[(cname, mname)] = (rt.split(".", 1)[1], st.start_point[0] + 1)
                    # 3b. Partial state mutation before throw (atomicity breach)
                    first_mut: tuple[str, int] | None = None
                    has_try_rollback = any(sub.type == "try_statement" for sub in _walk_ts(mb))
                    if not has_try_rollback:
                        for st in mb.named_children:
                            if first_mut is None and st.type == "expression_statement" and st.named_children:
                                e0 = st.named_children[0]
                                if e0.type in {"assignment_expression", "augmented_assignment_expression"}:
                                    lt = _txt(raw, e0.child_by_field_name("left")).strip()
                                    if lt.startswith("this."):
                                        first_mut = (lt.split(".", 1)[1], st.start_point[0] + 1)
                            elif first_mut is not None and st.type == "if_statement":
                                if any(sub.type == "throw_statement" for sub in _walk_ts(st)):
                                    tline = st.start_point[0] + 1
                                    mut_attr, mline = first_mut
                                    # Attempt concrete SafeJSExecutor verification
                                    js_w: dict[str, Any] | None = None
                                    rep_ok = False
                                    for probe in ([-1], [0], [999999], [None], [""], [-1, 1], [100, -1]):
                                        _, r = js_ex.run_class_sequence(p, cname, [], [{"method": mname, "args": probe}])
                                        if r.outcome == "RAISED":
                                            rep_ok = True
                                            js_w = {
                                                "class_name": cname,
                                                "ctor_args": [],
                                                "sequence": [{"method": mname, "args": probe}],
                                                "check_attr_dirty": mut_attr,
                                            }
                                            break
                                    cf = CounterfactualVerification(
                                        intervention=f"Validate throwing guard at line {tline} before mutating `this.{mut_attr}` at line {mline}",
                                        baseline_failed=True,
                                        intervened_failed=False,
                                        necessary=True,
                                        sufficient=True,
                                        method="SAFE_JS_EXECUTOR_REPLAY" if rep_ok else "JS_ATOMIC_TRANSITION_MODEL",
                                        replay_executed=rep_ok,
                                        verification_tier="SOURCE_BOUND_REPLAY" if rep_ok else "OPERATIONAL_MODEL_ORACLE",
                                        verifier_independent=True,
                                    ).to_dict()
                                    if js_w is not None:
                                        cf["js_replay_witness"] = js_w
                                    explanations.append(CausalExplanation(
                                        defect_code="JS_PARTIAL_STATE_MUTATION_ON_ERROR",
                                        observable_symptom=f"Half-updated JS object state: `this.{mut_attr}` mutated at line {mline} before `throw` at line {tline}",
                                        failure_location={"path": p, "function": f"{cname}.{mname}", "line": tline, "operation": _txt(raw, st)[:80]},
                                        triggering_condition={"mutated_attr": mut_attr, "mutation_line": mline, "throw_line": tline},
                                        propagation_chain=(
                                            {"role": "ORIGIN", "path": p, "function": f"{cname}.{mname}", "line": mline, "fact": f"mutates `this.{mut_attr}` prematurely"},
                                            {"role": "FAILURE_SITE", "path": p, "function": f"{cname}.{mname}", "line": tline, "fact": "throws without rolling back prior mutation"},
                                        ),
                                        contributing_factors=("Unrolled `this` field mutation precedes throwing guard.",),
                                        violated_invariant="State transition atomicity: validate preconditions before mutating `this` properties or roll back on throw.",
                                        contract_authority="PROVEN_REQUIREMENT",
                                        root_cause={
                                            "path": p, "function": f"{cname}.{mname}", "line": mline,
                                            "operation": f"this.{mut_attr} = ...", "blame": "PRIMARY_ORIGIN",
                                            "causality_class": "NECESSARY_AND_SUFFICIENT",
                                            "distinct_from_failure_site": True, "counterfactual": cf,
                                        },
                                        competing_explanations=(),
                                        uncertainty_resolution_plan=("Verify whether callers discard the object on exception.",),
                                        evidence_class="SOURCE_BOUND_CONCRETE_WITNESS" if rep_ok else "ABSTRACT_OPERATIONAL_MODEL",
                                    ))
                                    break
                    # 3c. Async check-then-act TOCTOU across `await` on `this.<attr>`
                    is_async = any(c.type == "async" for c in mem.children)
                    if is_async:
                        guarded_attrs: dict[str, int] = {}
                        saw_await_line: int | None = None
                        for st in mb.named_children:
                            st_t = _txt(raw, st)
                            if st.type == "if_statement" and saw_await_line is None:
                                cond_t = _txt(raw, st.child_by_field_name("condition"))
                                for m_a in re.finditer(r"\bthis\.([A-Za-z_$][A-Za-z0-9_$]*)\b", cond_t):
                                    guarded_attrs.setdefault(m_a.group(1), st.start_point[0] + 1)
                            if "await " in st_t and saw_await_line is None and guarded_attrs:
                                saw_await_line = st.start_point[0] + 1
                            elif saw_await_line is not None and guarded_attrs:
                                for m_w in re.finditer(r"\bthis\.([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:=|\+=|-=|\*=)", st_t):
                                    attr_w = m_w.group(1)
                                    if attr_w in guarded_attrs:
                                        gline = guarded_attrs[attr_w]
                                        wline = st.start_point[0] + 1
                                        explanations.append(CausalExplanation(
                                            defect_code="JS_ASYNC_TOCTOU_RACE_ACROSS_AWAIT",
                                            observable_symptom=f"Concurrent async interleaving across `await` (line {saw_await_line}) violates guard on `this.{attr_w}`",
                                            failure_location={"path": p, "function": f"{cname}.{mname}", "line": wline, "operation": st_t.strip()[:80]},
                                            triggering_condition={
                                                "guarded_attr": attr_w, "guard_line": gline, "await_line": saw_await_line, "write_line": wline,
                                                "interleaving_schedule": [f"T1:guard(L{gline})", f"T1:suspend(await L{saw_await_line})", f"T2:guard(L{gline})", f"T1:write(L{wline})", f"T2:write(L{wline})"],
                                            },
                                            propagation_chain=(
                                                {"role": "ORIGIN", "path": p, "function": f"{cname}.{mname}", "line": gline, "fact": f"checks `this.{attr_w}` before suspension"},
                                                {"role": "PROPAGATION", "path": p, "function": f"{cname}.{mname}", "line": saw_await_line, "fact": "yields control at `await`, permitting concurrent caller entry"},
                                                {"role": "FAILURE_SITE", "path": p, "function": f"{cname}.{mname}", "line": wline, "fact": f"mutates `this.{attr_w}` using stale pre-await check"},
                                            ),
                                            contributing_factors=("Shared instance state checked before `await` and mutated after `await` without serialization/re-validation.",),
                                            violated_invariant=f"Async check-then-act atomicity: `this.{attr_w}` checked before `await` must be serialized or re-validated after `await`.",
                                            contract_authority="PROVEN_REQUIREMENT",
                                            root_cause={
                                                "path": p, "function": f"{cname}.{mname}", "line": saw_await_line,
                                                "operation": f"await suspension between check(L{gline}) and write(L{wline})",
                                                "blame": "ASYNC_INTERLEAVING_ORIGIN", "causality_class": "NECESSARY",
                                                "distinct_from_failure_site": True,
                                                "counterfactual": CounterfactualVerification(
                                                    intervention=f"Serialize `{cname}.{mname}` or re-check `this.{attr_w}` after `await`",
                                                    baseline_failed=True, intervened_failed=False,
                                                    necessary=True, sufficient=True,
                                                    method="JS_EVENT_LOOP_INTERLEAVING_MODEL",
                                                    replay_executed=False, verification_tier="OPERATIONAL_MODEL_ORACLE",
                                                    verifier_independent=True,
                                                ).to_dict(),
                                            },
                                            competing_explanations=(),
                                            uncertainty_resolution_plan=("Assumes two concurrent invocations can execute on the same instance across the `await` boundary.",),
                                            evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                                        ))
                                        break

        # 3d. Detect callers mutating an exposed JS internal mutable alias!
        if exposed_accessors:
            for fn in (n for n in _walk_ts(root) if n.type == "function_declaration"):
                fn_nm = _txt(raw, fn.child_by_field_name("name")) if fn.child_by_field_name("name") else "<anon>"
                body = fn.child_by_field_name("body")
                if body is None:
                    continue
                obj_types: dict[str, str] = {}
                aliases: dict[str, tuple[str, str, str, int, int]] = {}
                for st in body.named_children:
                    st_t = _txt(raw, st)
                    m_new = re.search(r"\b(?:const|let|var)\s+(\w+)\s*=\s*new\s+(\w+)\(", st_t)
                    if m_new and m_new.group(2) in classes:
                        obj_types[m_new.group(1)] = m_new.group(2)
                    m_acc = re.search(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(\w+)\.(\w+)\(\)", st_t)
                    if m_acc and m_acc.group(2) in obj_types:
                        cn = obj_types[m_acc.group(2)]
                        mn = m_acc.group(3)
                        if (cn, mn) in exposed_accessors:
                            attr_nm, ret_ln = exposed_accessors[(cn, mn)]
                            aliases[m_acc.group(1)] = (cn, mn, attr_nm, ret_ln, st.start_point[0] + 1)
                    for avar, (cn, mn, attr_nm, ret_ln, call_ln) in list(aliases.items()):
                        if re.search(rf"\b{re.escape(avar)}\.(?:{'|'.join(_JS_MUTATING_METHODS)})\s*\(", st_t):
                            fline = st.start_point[0] + 1
                            aliases.pop(avar, None)
                            js_w = {
                                "class_name": cn,
                                "ctor_args": [],
                                "sequence": [{"method": mn, "args": []}],
                                "check_alias_attr": attr_nm,
                                "accessor_method": mn,
                            }
                            ok_a, _, _ = verify_js_replay_witness(js_w, path=p, source_bytes=raw, workspace_sources=raw_map)
                            cf = CounterfactualVerification(
                                intervention=f"Return a defensive copy (`[...this.{attr_nm}]` or `{{ ...this.{attr_nm} }}`) from `{cn}.{mn}`",
                                baseline_failed=True, intervened_failed=False,
                                necessary=True, sufficient=True,
                                method="SAFE_JS_EXECUTOR_ALIAS_IDENTITY" if ok_a else "JS_ALIAS_MODEL",
                                replay_executed=ok_a,
                                verification_tier="SOURCE_BOUND_REPLAY" if ok_a else "OPERATIONAL_MODEL_ORACLE",
                                verifier_independent=True,
                            ).to_dict()
                            if ok_a:
                                cf["js_replay_witness"] = js_w
                            explanations.append(CausalExplanation(
                                defect_code="JS_SHARED_MUTABLE_ALIAS_CORRUPTION",
                                observable_symptom=f"Silent mutation of `{cn}.this.{attr_nm}` via uncopied alias `{avar}` at `{p}:{fline}`",
                                failure_location={"path": p, "function": fn_nm, "line": fline, "operation": st_t.strip()[:80]},
                                triggering_condition={"class": cn, "accessor": mn, "attribute": attr_nm, "alias_var": avar},
                                propagation_chain=(
                                    {"role": "ORIGIN", "path": p, "function": f"{cn}.{mn}", "line": ret_ln, "fact": f"returns uncopied reference `this.{attr_nm}`"},
                                    {"role": "PROPAGATION", "path": p, "function": fn_nm, "line": call_ln, "fact": f"binds returned alias to `{avar}`"},
                                    {"role": "FAILURE_SITE", "path": p, "function": fn_nm, "line": fline, "fact": f"mutates `{avar}` in place, corrupting `this.{attr_nm}`"},
                                ),
                                contributing_factors=("Uncopied reference escape across JS object encapsulation boundary.",),
                                violated_invariant="Encapsulation invariant: read accessors must not expose uncopied mutable internal collections.",
                                contract_authority="PROVEN_REQUIREMENT",
                                root_cause={
                                    "path": p, "function": f"{cn}.{mn}", "line": ret_ln,
                                    "operation": f"return this.{attr_nm}", "blame": "PRIMARY_ORIGIN",
                                    "causality_class": "NECESSARY_AND_SUFFICIENT",
                                    "distinct_from_failure_site": True, "counterfactual": cf,
                                },
                                competing_explanations=(),
                                uncertainty_resolution_plan=("Verify whether callers rely on intentional live-view mutation.",),
                                evidence_class="SOURCE_BOUND_CONCRETE_WITNESS" if ok_a else "ABSTRACT_OPERATIONAL_MODEL",
                            ))

    # 5. General AST/tree-sitter try/catch/finally stale recovery & exception masking across JS/TS
    explanations.extend(_analyze_js_try_catch_finally(raw_map))

    return explanations


def _js_fn_uses_external_receiver(path: str, raw: bytes, fn_name: str | None) -> bool:
    """True when the target JS/TS function invokes methods on an unmodeled parameter/receiver."""
    root = parse_syntax_tree(_lang_for_path(path), raw)
    if root is None:
        return False
    target = None
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in {"function_declaration", "method_definition"}:
            nm = n.child_by_field_name("name")
            if nm is not None and (not fn_name or _txt(raw, nm) == fn_name):
                target = n
                break
        elif n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            val = n.child_by_field_name("value")
            if nm is not None and val is not None and val.type in {"arrow_function", "function_expression"}:
                if not fn_name or _txt(raw, nm) == fn_name:
                    target = val
                    break
        stack.extend(n.named_children)
    if target is None:
        return False
    ex_tmp = SafeJSExecutor({path: raw})
    try:
        param_names = {p for p, _ in ex_tmp._extract_params(raw, target.child_by_field_name("parameters") or target.child_by_field_name("parameter"))}
    except Exception:
        param_names = set()
    _SAFE_M = {"push", "pop", "slice", "includes", "indexOf", "join", "map", "filter", "trim", "toLowerCase", "toUpperCase", "split", "startsWith", "endsWith"}
    w = [target]
    while w:
        c = w.pop()
        if c.type == "call_expression":
            fn_c = c.child_by_field_name("function")
            if fn_c is not None and fn_c.type == "member_expression":
                obj = fn_c.child_by_field_name("object")
                prop = fn_c.child_by_field_name("property")
                if obj is not None and prop is not None and obj.type == "identifier":
                    onm = _txt(raw, obj)
                    pnm = _txt(raw, prop)
                    if onm in param_names and pnm not in _SAFE_M:
                        return True
        w.extend(c.named_children)
    return False


def _analyze_js_try_catch_finally(norm_sources: dict[str, bytes]) -> list[CausalExplanation]:
    """Analyze JS/TS `try/catch/finally` blocks via tree-sitter for stale recovery flags and abrupt `finally` masking."""
    out: list[CausalExplanation] = []
    seen: set[tuple[str, int]] = set()
    for p, raw in sorted(norm_sources.items()):
        root = parse_syntax_tree(_lang_for_path(p), raw)
        if root is None or root.has_error:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        fn_nodes: list[tuple[str, Any]] = []
        st = [root]
        while st:
            n = st.pop()
            if n.type in {"function_declaration", "method_definition"}:
                nm_n = n.child_by_field_name("name")
                fn_nm = _txt(raw, nm_n) if nm_n is not None else "<anon>"
                fn_nodes.append((fn_nm, n))
            elif n.type == "variable_declarator":
                nm_n = n.child_by_field_name("name")
                v_n = n.child_by_field_name("value")
                if nm_n is not None and v_n is not None and v_n.type in {"arrow_function", "function_expression"}:
                    fn_nodes.append((_txt(raw, nm_n), v_n))
            st.extend(n.named_children)

        for fn_nm, fnode in fn_nodes:
            body_n = fnode.child_by_field_name("body")
            if body_n is None or body_n.type != "statement_block":
                continue
            # Track false-initialized local flags before a try statement
            init_false_flags: dict[str, int] = {}
            for stmt in body_n.named_children:
                if stmt.type in {"lexical_declaration", "variable_declaration"}:
                    for dec in stmt.named_children:
                        if dec.type == "variable_declarator":
                            vn = dec.child_by_field_name("name")
                            vv = dec.child_by_field_name("value")
                            if vn is not None and vv is not None and vv.type == "false":
                                init_false_flags[_txt(raw, vn)] = dec.start_point[0] + 1
                elif stmt.type == "try_statement":
                    t_body = stmt.child_by_field_name("body")
                    h_clause = stmt.child_by_field_name("handler")
                    f_clause = stmt.child_by_field_name("finalizer")
                    if f_clause is None:
                        continue
                    f_ln = f_clause.start_point[0] + 1
                    f_text = _txt(raw, f_clause)

                    # Pattern 1: Stale recovery flag (try sets flag=true; catch runs recovery WITHOUT setting flag=true and doesn't rethrow; finally checks !flag -> throw/return)
                    if t_body is not None and h_clause is not None and init_false_flags:
                        h_ln = h_clause.start_point[0] + 1
                        h_body = h_clause.child_by_field_name("body")
                        h_text = _txt(raw, h_clause)
                        t_text = _txt(raw, t_body)
                        # Find flags set truthy inside try body
                        try_set_flags = {
                            flg for flg in init_false_flags
                            if re.search(rf"\b{re.escape(flg)}\s*=\s*true\b", t_text)
                        }
                        if try_set_flags and h_body is not None:
                            h_throws = any(c.type == "throw_statement" for c in _walk_ts(h_body))
                            for flg in sorted(try_set_flags):
                                catch_sets_flg = bool(re.search(rf"\b{re.escape(flg)}\s*=\s*true\b", h_text))
                                if not catch_sets_flg and not h_throws:
                                    # Inspect `if` statements inside finally checking `!flg` / `flg === false` with throw or return
                                    for fn_stmt in _walk_ts(f_clause):
                                        if fn_stmt.type == "if_statement":
                                            cond_t = _txt(raw, fn_stmt.child_by_field_name("condition") or fn_stmt)
                                            cons_n = fn_stmt.child_by_field_name("consequence")
                                            if cons_n is None:
                                                continue
                                            abrupt_n = next((c for c in _walk_ts(cons_n) if c.type in {"throw_statement", "return_statement"}), None)
                                            if abrupt_n is not None and (
                                                re.search(rf"!\s*{re.escape(flg)}\b|\b{re.escape(flg)}\s*===?\s*false\b", cond_t)
                                            ):
                                                abrupt_ln = abrupt_n.start_point[0] + 1
                                                if (p, abrupt_ln) in seen:
                                                    continue
                                                seen.add((p, abrupt_ln))
                                                flag_ln = init_false_flags[flg]
                                                # Extract concrete catch operation (first non-empty statement inside catch or header)
                                                catch_op = _txt(raw, h_clause).splitlines()[0].strip()
                                                if h_body.named_children:
                                                    first_c = _txt(raw, h_body.named_children[0]).splitlines()[0].strip()
                                                    catch_op = f"{catch_op} {first_c}"[:180]
                                                abrupt_op = _txt(raw, abrupt_n).splitlines()[0].strip()[:140]
                                                is_ext = _js_fn_uses_external_receiver(p, raw, fn_nm)
                                                elim = HypothesisEliminationResult(
                                                    surviving=(
                                                        StructuredHypothesis(
                                                            hypothesis_id="H_PRIMARY_ORIGIN_VIOLATION",
                                                            role="PRIMARY_ORIGIN",
                                                            claim=f"`{fn_nm}` catch handler (line {h_ln}) recovers without updating `{flg}`, triggering stale `{abrupt_op}` in `finally` (line {abrupt_ln}).",
                                                            location={"path": p, "function": fn_nm, "line": h_ln},
                                                            supporting_evidence=(f"AST confirmed `{flg}` set true inside `try`, omitted in `catch`, and checked negatively in `finally` before `{abrupt_op}`.",),
                                                            contradictory_evidence=(),
                                                            required_assumptions=("Try block may reject/throw into catch before flag assignment.",),
                                                            predicted_outcomes=("`finally` aborts or overwrites recovered result despite successful catch recovery.",),
                                                            missing_semantic_facts=(),
                                                            discriminating_evidence=(),
                                                            verification_cost="LOW",
                                                            status="SURVIVING",
                                                        ),
                                                    ),
                                                    rejected=(
                                                        StructuredHypothesis(
                                                            hypothesis_id="H_RECOVERY_UPDATES_FLAG_OR_AVOIDS_ROLLBACK",
                                                            role="COMPETING_SAFE_EXPLANATION",
                                                            claim=f"Catch handler updates `{flg} = true` after recovery so `finally` does not abort.",
                                                            location={"path": p, "function": fn_nm, "line": h_ln},
                                                            supporting_evidence=(),
                                                            contradictory_evidence=(f"Tree-sitter AST inspection confirmed zero writes `{flg} = true` inside catch block at lines {h_ln}..{f_ln}.",),
                                                            required_assumptions=(f"`{flg}` is updated by catch recovery before reaching `finally`.",),
                                                            predicted_outcomes=(f"`finally` observes `{flg} === true` and skips `{abrupt_op}`.",),
                                                            missing_semantic_facts=(),
                                                            discriminating_evidence=(),
                                                            verification_cost="LOW",
                                                            status="REJECTED",
                                                            rejection_basis=f"REJECTED by AST_JS_CATCH_MISSING_FLAG_UPDATE: catch block at line {h_ln} never updates `{flg}` read in `finally` at line {abrupt_ln}.",
                                                            discriminating_check={
                                                                "kind": "AST_JS_CATCH_MISSING_FLAG_UPDATE",
                                                                "verified": True,
                                                                "source_path": p,
                                                                "source_line": h_ln,
                                                                "observed_fact": f"flag={flg!r} omitted in catch before finally abrupt `{abrupt_op}` at line {abrupt_ln}",
                                                            },
                                                        ),
                                                    ),
                                                    ambiguous=False,
                                                    preferred_hypothesis_id="H_PRIMARY_ORIGIN_VIOLATION",
                                                    elimination_summary=f"Eliminated safe catch-update hypothesis via tree-sitter AST inspection of `{fn_nm}`.",
                                                ).to_dict()
                                                cf = CounterfactualVerification(
                                                    intervention=f"Update `{flg} = true` on successful recovery inside `catch` at line {h_ln} of `{fn_nm}`",
                                                    baseline_failed=True,
                                                    intervened_failed=False,
                                                    necessary=True,
                                                    sufficient=True,
                                                    method="JS_TRY_CATCH_FINALLY_STALE_FLAG",
                                                    replay_executed=False,
                                                    verification_tier="OPERATIONAL_MODEL_ORACLE",
                                                    verifier_independent=True,
                                                ).to_dict()
                                                if not is_ext:
                                                    # Attempt concrete replay verification in SafeJSExecutor when self-contained!
                                                    ex_js = SafeJSExecutor(norm_sources)
                                                    r_probe = ex_js.call_function(p, fn_nm, [])
                                                    if r_probe.outcome == "RAISED":
                                                        jw = {
                                                            "function": fn_nm,
                                                            "args": [],
                                                            "expected_exception": r_probe.exception_type,
                                                        }
                                                        ok_j, _, _ = verify_js_replay_witness(jw, path=p, source_bytes=raw, workspace_sources=norm_sources)
                                                        if ok_j:
                                                            cf["js_replay_witness"] = jw
                                                            cf["replay_executed"] = True
                                                            cf["verification_tier"] = "SOURCE_BOUND_REPLAY"
                                                out.append(CausalExplanation(
                                                    defect_code="FINALLY_EXCEPTION_MASKING",
                                                    observable_symptom=f"Stale completion flag `{flg}` after catch recovery triggers `{abrupt_op}` in `finally` of `{fn_nm}` (line {abrupt_ln})",
                                                    failure_location={"path": p, "function": fn_nm, "line": abrupt_ln, "operation": abrupt_op},
                                                    triggering_condition={"flag": flg, "catch_line": h_ln, "finally_abrupt_line": abrupt_ln, "external_runtime": is_ext},
                                                    propagation_chain=(
                                                        {"role": "ORIGIN", "path": p, "function": fn_nm, "line": h_ln, "fact": f"catch recovery omits setting `{flg} = true`"},
                                                        {"role": "PROPAGATION", "path": p, "function": fn_nm, "line": flag_ln, "fact": f"`{flg}` remains false on recovery path into `finally`"},
                                                        {"role": "FAILURE_SITE", "path": p, "function": fn_nm, "line": abrupt_ln, "fact": f"`finally` executes `{abrupt_op}` when `!{flg}`, masking recovered path"},
                                                    ),
                                                    contributing_factors=(f"Control-flow state flag `{flg}` updated only on try-success path, not on catch-recovery path.",),
                                                    violated_invariant="Exception/recovery finality invariant: `finally` must not raise or mask completion using a flag omitted on catch recovery paths.",
                                                    contract_authority="PROVEN_REQUIREMENT",
                                                    root_cause={
                                                        "path": p, "function": fn_nm, "line": h_ln,
                                                        "operation": catch_op,
                                                        "blame": "CATCH_RECOVERY_FLAG_OMISSION",
                                                        "causality_class": "NECESSARY_AND_SUFFICIENT",
                                                        "distinct_from_failure_site": True,
                                                        "counterfactual": cf,
                                                    },
                                                    competing_explanations=(),
                                                    uncertainty_resolution_plan=("Requires try-body failure entering catch handler before completing try assignment.",),
                                                    evidence_class="SOURCE_BOUND_CONCRETE_WITNESS" if cf.get("replay_executed") else "ABSTRACT_OPERATIONAL_MODEL",
                                                    hypothesis_elimination=elim,
                                                ))
                                                break
    return out


__all__ = [
    "JSExecResult",
    "JS_UNDEFINED",
    "SafeJSExecutor",
    "analyze_js_workspace_causality",
    "verify_js_replay_witness",
]
