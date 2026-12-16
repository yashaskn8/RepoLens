"""Cross-language API, schema, nullability, and serialization contract verification.

Bridges Python (FastAPI/APIRouter/Pydantic BaseModel) and JavaScript/TypeScript
(fetch/axios/request HTTP clients and Express routes) using a unified,
language-neutral boundary IR.

Strictly analytical, deterministic, non-agentic, and LLM-independent:
- Never invents routes, schemas, or cross-service links when URLs or payloads
  are dynamically computed; records unresolved calls explicitly.
- Verifies every detected cross-language mismatch with a genuine modeled
  contract counterfactual (adding the missing required field or aligning the
  schema field eliminates the mismatch).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from app.agent_runtime.causal_root_cause import (
    CausalExplanation,
    CompetingExplanation,
    CounterfactualVerification,
    _derive_causality_class,
)
from app.ingestion.parser import parse_syntax_tree


@dataclass(frozen=True)
class SchemaField:
    name: str
    annotation: str
    required: bool
    nullable: bool
    line: int


@dataclass(frozen=True)
class SchemaModel:
    name: str
    path: str
    line: int
    fields: dict[str, SchemaField]


@dataclass(frozen=True)
class BoundaryEndpoint:
    language: str
    path: str
    line: int
    function: str
    method: str
    route: str
    request_model: str | None = None
    response_model: str | None = None
    request_keys_read: tuple[str, ...] = ()
    response_keys_emitted: tuple[str, ...] = ()


@dataclass(frozen=True)
class BoundaryCall:
    language: str
    path: str
    line: int
    function: str | None
    method: str
    route: str
    payload_keys: tuple[str, ...] | None  # None => dynamic/unknown payload!
    payload_null_keys: tuple[str, ...] = ()
    response_keys_accessed: tuple[str, ...] = ()
    is_literal_route: bool = True


def _normalize_route(raw_route: str) -> str:
    route = raw_route.strip()
    if "?" in route:
        route = route.split("?", 1)[0]
    route = re.sub(r"\$\{[^}]+\}", "{param}", route)
    route = re.sub(r":[A-Za-z_]\w*", "{param}", route)
    route = re.sub(r"\{[^}]+\}", "{param}", route)
    if not route.startswith("/"):
        route = "/" + route
    return route.rstrip("/") or "/"


def _py_allows_none(ann: str) -> bool:
    clean = ann.replace(" ", "")
    return (
        clean in {"None", "Any", "typing.Any", "t.Any", "object"}
        or "None" in clean.split("|")
        or clean.startswith(("Optional[", "typing.Optional[", "t.Optional["))
    )


def extract_python_schemas_and_endpoints(
    py_modules: dict[str, ast.Module],
) -> tuple[dict[str, SchemaModel], list[BoundaryEndpoint]]:
    """Extract Pydantic BaseModel schemas and FastAPI/APIRouter endpoints from Python ASTs."""
    schemas: dict[str, SchemaModel] = {}
    endpoints: list[BoundaryEndpoint] = []

    for path, mod in py_modules.items():
        # Detect APIRouter(prefix="/...") bindings
        router_prefixes: dict[str, str] = {}
        for stmt in mod.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)):
                cname = ast.unparse(stmt.value.func).rsplit(".", 1)[-1]
                if cname == "APIRouter":
                    for kw in stmt.value.keywords:
                        if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            router_prefixes[stmt.targets[0].id] = kw.value.value.rstrip("/")

        # Extract Pydantic BaseModel subclasses
        for node in mod.body:
            if isinstance(node, ast.ClassDef):
                bases = {ast.unparse(b).rsplit(".", 1)[-1] for b in node.bases}
                if "BaseModel" in bases:
                    fields: dict[str, SchemaField] = {}
                    for stmt in node.body:
                        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                            fname = stmt.target.id
                            if fname.startswith("_") or fname == "model_config":
                                continue
                            ann = ast.unparse(stmt.annotation)
                            nullable = _py_allows_none(ann)
                            # Required if no default value OR Field(...) with Ellipsis first arg
                            has_default = stmt.value is not None
                            if isinstance(stmt.value, ast.Call):
                                callee = ast.unparse(stmt.value.func).rsplit(".", 1)[-1]
                                if callee == "Field":
                                    if stmt.value.args and isinstance(stmt.value.args[0], ast.Constant) and stmt.value.args[0].value is Ellipsis:
                                        has_default = False
                                    elif not stmt.value.args and not any(k.arg in {"default", "default_factory"} for k in stmt.value.keywords):
                                        has_default = False
                            fields[fname] = SchemaField(
                                name=fname, annotation=ann, required=not has_default,
                                nullable=nullable, line=stmt.lineno,
                            )
                    if fields:
                        schemas[node.name] = SchemaModel(name=node.name, path=path, line=node.lineno, fields=fields)

        # Extract FastAPI/APIRouter route handlers
        for node in mod.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                    continue
                http_method = dec.func.attr.upper()
                if http_method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    continue
                if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
                    continue
                owner = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
                prefix = router_prefixes.get(owner, "")
                route = _normalize_route(prefix + dec.args[0].value)

                # Request body model: first parameter annotated with a known BaseModel or non-builtin PascalCase type
                req_model = None
                for arg in (*node.args.posonlyargs, *node.args.args):
                    if arg.annotation is not None:
                        ann = ast.unparse(arg.annotation).rsplit(".", 1)[-1]
                        if ann in schemas or (ann[:1].isupper() and ann not in {"Request", "Response", "Session", "Depends", "Any", "Dict", "List", "Optional"}):
                            req_model = ann
                            break
                resp_model = None
                for kw in dec.keywords:
                    if kw.arg == "response_model":
                        resp_model = ast.unparse(kw.value).rsplit(".", 1)[-1]
                if resp_model is None and node.returns is not None:
                    ret_s = ast.unparse(node.returns).rsplit(".", 1)[-1]
                    if ret_s in schemas:
                        resp_model = ret_s

                # Collect literal dict keys returned in `return {...}`
                emitted_keys: list[str] = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Dict):
                        for k in sub.value.keys:
                            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                                emitted_keys.append(k.value)

                endpoints.append(BoundaryEndpoint(
                    language="python", path=path, line=node.lineno, function=node.name,
                    method=http_method, route=route, request_model=req_model,
                    response_model=resp_model, response_keys_emitted=tuple(dict.fromkeys(emitted_keys)),
                ))

    return schemas, endpoints


def _js_str(raw: bytes, node) -> str:
    return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _extract_js_object_keys(raw: bytes, obj_node) -> tuple[tuple[str, ...] | None, tuple[str, ...]]:
    """Extract literal top-level keys and explicitly-null keys from a JS object literal.

    Returns (None, ()) if the object uses spread (`...other`), preserving soundness!
    """
    if obj_node is None or obj_node.type != "object":
        return None, ()
    keys: list[str] = []
    null_keys: list[str] = []
    for ch in obj_node.named_children:
        if ch.type == "spread_element":
            return None, ()
        if ch.type == "shorthand_property_identifier":
            keys.append(_js_str(raw, ch))
        elif ch.type == "pair":
            knode = ch.child_by_field_name("key")
            vnode = ch.child_by_field_name("value")
            if knode is not None and knode.type in {"property_identifier", "string"}:
                k = _js_str(raw, knode).strip("'\"")
                keys.append(k)
                if vnode is not None and vnode.type in {"null", "undefined"}:
                    null_keys.append(k)
    return tuple(dict.fromkeys(keys)), tuple(dict.fromkeys(null_keys))


def _resolve_symbolic_js_route_vars(raw: bytes, root) -> tuple[dict[str, tuple[str, str | None]], dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]]]:
    """Symbolically propagate env-default route strings (`process.env.X || '/route'`) and helper payload object keys.

    Returns:
      - route_vars: var_name -> (resolved_route_str, env_var_name_or_None)
      - payload_builders: fn_name -> (returned_object_keys, returned_null_keys)
    """
    route_vars: dict[str, tuple[str, str | None]] = {}
    payload_builders: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {}

    stack = [root]
    visited = 0
    while stack and visited < 12_000:
        n = stack.pop()
        visited += 1
        # Resolve `const ep = process.env.FOO || '/path'` or `const ep = '/path'`
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            val = n.child_by_field_name("value")
            if nm is not None and nm.type == "identifier" and val is not None:
                vname = _js_str(raw, nm)
                vtxt = _js_str(raw, val).strip()
                if val.type == "string":
                    s = vtxt.strip("'\"")
                    if s.startswith("/"):
                        route_vars[vname] = (s, None)
                else:
                    env_m = re.search(r"process\.env\.([A-Z0-9_]+)\s*(?:\|\||\?\?)\s*['\"](/[^'\"]+)['\"]", vtxt)
                    if env_m:
                        route_vars[vname] = (env_m.group(2), env_m.group(1))
                    else:
                        # Ternary normalization: `ep.startsWith('/') ? ep : `/${ep}``
                        tern_m = re.match(r"([A-Za-z_]\w*)\.startsWith\(['\"]\/['\"]\)\s*\?\s*\1\s*:", vtxt)
                        if tern_m and tern_m.group(1) in route_vars:
                            route_vars[vname] = route_vars[tern_m.group(1)]
        # Extract helper payload builder functions (`function buildReq(...) { const req = { ... }; return req; }` or `return { ... }`)
        if n.type == "function_declaration":
            fn_nm = n.child_by_field_name("name")
            body = n.child_by_field_name("body")
            if fn_nm is not None and body is not None:
                fname = _js_str(raw, fn_nm)
                local_objs: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {}
                for sub in body.named_children:
                    if sub.type in {"lexical_declaration", "variable_declaration"}:
                        for decl in sub.named_children:
                            if decl.type == "variable_declarator":
                                dnm = decl.child_by_field_name("name")
                                dval = decl.child_by_field_name("value")
                                if dnm and dnm.type == "identifier" and dval and dval.type == "object":
                                    local_objs[_js_str(raw, dnm)] = _extract_js_object_keys(raw, dval)
                    elif sub.type == "return_statement" and sub.named_children:
                        rv = sub.named_children[0]
                        if rv.type == "object":
                            payload_builders[fname] = _extract_js_object_keys(raw, rv)
                        elif rv.type == "identifier" and _js_str(raw, rv) in local_objs:
                            payload_builders[fname] = local_objs[_js_str(raw, rv)]
        stack.extend(reversed(n.named_children))

    return route_vars, payload_builders


def extract_js_boundary_calls(
    js_sources: dict[str, tuple[str, bytes]],  # path -> (language, raw_bytes)
) -> tuple[list[BoundaryCall], list[dict[str, Any]]]:
    """Extract HTTP client calls, symbolically resolved env-default routes, and literal/helper payloads from JS/TS."""
    calls: list[BoundaryCall] = []
    unresolved: list[dict[str, Any]] = []

    # Pre-pass: collect payload-builder helpers across all loaded JS modules!
    global_builders: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {}
    parsed_roots: dict[str, tuple[str, bytes, Any, dict[str, tuple[str, str | None]]]] = {}
    for path, (lang, raw) in js_sources.items():
        root = parse_syntax_tree(lang, raw)
        if root is None or root.has_error:
            continue
        rvars, builders = _resolve_symbolic_js_route_vars(raw, root)
        global_builders.update(builders)
        parsed_roots[path] = (lang, raw, root, rvars)

    for path, (lang, raw, root, route_vars) in parsed_roots.items():
        # Track local payload variables assigned from builder helpers: `const request = buildReq(...)`
        local_payload_vars: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {}
        stack = [root]
        visited = 0
        while stack and visited < 10_000:
            node = stack.pop()
            visited += 1
            if node.type == "variable_declarator":
                nm = node.child_by_field_name("name")
                val = node.child_by_field_name("value")
                if nm is not None and nm.type == "identifier" and val is not None:
                    vname = _js_str(raw, nm)
                    if val.type == "object":
                        local_payload_vars[vname] = _extract_js_object_keys(raw, val)
                    elif val.type == "call_expression" and val.child_by_field_name("function") is not None:
                        callee = _js_str(raw, val.child_by_field_name("function")).rsplit(".", 1)[-1]
                        if callee in global_builders:
                            local_payload_vars[vname] = global_builders[callee]
            stack.extend(node.named_children)

        stack = [root]
        visited = 0
        while stack and visited < 10_000:
            node = stack.pop()
            visited += 1
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                if fn is not None and args is not None and args.named_children:
                    fn_txt = _js_str(raw, fn)
                    is_fetch = fn_txt == "fetch" or fn_txt.endswith(".fetch")
                    axios_m = re.match(r"^(?:[\w$.]+\.)?(get|post|put|patch|delete)$", fn_txt, re.I)
                    is_http_helper = is_fetch or (
                        axios_m is not None
                        and any(tok in fn_txt.lower() for tok in ("axios", "client", "http", "api"))
                    )
                    if is_http_helper:
                        url_arg = args.named_children[0]
                        url_txt = _js_str(raw, url_arg).strip()
                        ln = node.start_point[0] + 1
                        # Extract route path from string, template literal, OR symbolic env-default var (`${base}${ep}`)
                        route_match = None
                        is_literal_route = True
                        if url_arg.type in {"string", "template_string"}:
                            inner = url_txt[1:-1]
                            if re.match(r"^https?://", inner, re.I):
                                m = re.match(r"^https?://[^/]+(/.*)$", inner, re.I)
                                route_match = m.group(1) if m else "/"
                            elif inner.startswith("/"):
                                route_match = inner
                            elif re.match(r"^\$\{[^}]+\}(/.*)$", inner):
                                route_match = re.match(r"^\$\{[^}]+\}(/.*)$", inner).group(1)
                            else:
                                # Symbolic template `${base}${endpointVar}` where endpointVar resolved from env-default!
                                sym_m = re.match(r"^\$\{[^}]+\}\$\{([A-Za-z_]\w*)\}$", inner)
                                if sym_m and sym_m.group(1) in route_vars:
                                    route_match, env_nm = route_vars[sym_m.group(1)]
                                    is_literal_route = env_nm is None
                        elif url_arg.type == "identifier" and url_txt in route_vars:
                            route_match, env_nm = route_vars[url_txt]
                            is_literal_route = env_nm is None
                        if route_match is None:
                            unresolved.append({"path": path, "line": ln, "call": fn_txt[:80], "reason": "DYNAMIC_URL_UNRESOLVED"})
                        else:
                            method = axios_m.group(1).upper() if axios_m else "GET"
                            payload_keys: tuple[str, ...] | None = None
                            null_keys: tuple[str, ...] = ()
                            if is_fetch and len(args.named_children) >= 2 and args.named_children[1].type == "object":
                                opts = args.named_children[1]
                                for ch in opts.named_children:
                                    if ch.type != "pair":
                                        continue
                                    k = _js_str(raw, ch.child_by_field_name("key")).strip("'\"") if ch.child_by_field_name("key") else ""
                                    v = ch.child_by_field_name("value")
                                    if k == "method" and v is not None and v.type == "string":
                                        method = _js_str(raw, v).strip("'\"").upper()
                                    elif k == "body" and v is not None:
                                        if v.type == "call_expression" and _js_str(raw, v.child_by_field_name("function")) == "JSON.stringify":
                                            sargs = v.child_by_field_name("arguments")
                                            if sargs and sargs.named_children:
                                                if sargs.named_children[0].type == "object":
                                                    payload_keys, null_keys = _extract_js_object_keys(raw, sargs.named_children[0])
                                                elif sargs.named_children[0].type == "identifier" and _js_str(raw, sargs.named_children[0]) in local_payload_vars:
                                                    payload_keys, null_keys = local_payload_vars[_js_str(raw, sargs.named_children[0])]
                                        elif v.type == "object":
                                            payload_keys, null_keys = _extract_js_object_keys(raw, v)
                                        elif v.type == "identifier" and _js_str(raw, v) in local_payload_vars:
                                            payload_keys, null_keys = local_payload_vars[_js_str(raw, v)]
                            elif axios_m and method in {"POST", "PUT", "PATCH"} and len(args.named_children) >= 2:
                                p_arg = args.named_children[1]
                                if p_arg.type == "object":
                                    payload_keys, null_keys = _extract_js_object_keys(raw, p_arg)
                                elif p_arg.type == "identifier" and _js_str(raw, p_arg) in local_payload_vars:
                                    payload_keys, null_keys = local_payload_vars[_js_str(raw, p_arg)]

                            calls.append(BoundaryCall(
                                language=lang, path=path, line=ln, function=_enclosing_js_function(node, raw),
                                method=method, route=_normalize_route(route_match),
                                payload_keys=payload_keys, payload_null_keys=null_keys,
                                is_literal_route=is_literal_route,
                            ))
            stack.extend(node.named_children)

    return calls, unresolved


def _enclosing_js_function(node: Any, raw: bytes) -> str | None:
    cur = getattr(node, "parent", None)
    while cur is not None:
        t = cur.type
        if t in {"function_declaration", "method_definition", "function_expression"}:
            name_n = cur.child_by_field_name("name")
            if name_n is not None:
                return raw[name_n.start_byte:name_n.end_byte].decode("utf-8", errors="replace").strip()
        elif t == "arrow_function":
            p = getattr(cur, "parent", None)
            if p is not None and p.type == "variable_declarator":
                name_n = p.child_by_field_name("name")
                if name_n is not None:
                    return raw[name_n.start_byte:name_n.end_byte].decode("utf-8", errors="replace").strip()
            if p is not None and p.type == "pair":
                key_n = p.child_by_field_name("key")
                if key_n is not None:
                    return raw[key_n.start_byte:key_n.end_byte].decode("utf-8", errors="replace").strip("\"'")
        cur = getattr(cur, "parent", None)
    return None


def _call_line_op(js_sources: dict[str, tuple[str, bytes]], path: str, line: int, fallback: str) -> str:
    pair = js_sources.get(path)
    if pair is None:
        return fallback
    lines = pair[1].decode("utf-8", errors="replace").splitlines()
    if 1 <= line <= len(lines):
        txt = lines[line - 1].strip()
        if txt:
            return txt[:180]
    return fallback


def analyze_cross_language_contracts(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
) -> tuple[list[CausalExplanation], list[dict[str, Any]]]:
    """Compose Python schemas/routes against JS/TS HTTP calls to detect verified cross-language contract drift."""
    schemas, endpoints = extract_python_schemas_and_endpoints(py_modules)
    calls, unresolved = extract_js_boundary_calls(js_sources)

    by_route_method: dict[tuple[str, str], list[BoundaryEndpoint]] = {}
    for ep in endpoints:
        by_route_method.setdefault((ep.route, ep.method), []).append(ep)

    explanations: list[CausalExplanation] = []
    for call in calls:
        matched = by_route_method.get((call.route, call.method))
        if not matched:
            continue
        if len(matched) > 1:
            unresolved.append({"path": call.path, "line": call.line, "route": call.route, "reason": "AMBIGUOUS_MULTIPLE_ENDPOINTS"})
            continue
        ep = matched[0]
        if ep.request_model and ep.request_model in schemas and call.payload_keys is not None:
            model = schemas[ep.request_model]
            sent = set(call.payload_keys)
            null_sent = set(call.payload_null_keys)

            # 1. Missing required schema field -> guaranteed HTTP 422 ValidationError!
            missing_req = sorted(f.name for f in model.fields.values() if f.required and f.name not in sent)
            if missing_req:
                # Genuine counterfactual: adding `missing_req` to `sent` satisfies all required fields!
                base_missing = [f.name for f in model.fields.values() if f.required and f.name not in sent]
                cf_sent = sent | set(missing_req)
                after_missing = [f.name for f in model.fields.values() if f.required and f.name not in cf_sent]
                cf = CounterfactualVerification(
                    intervention=f"Include required field(s) {missing_req} in {call.path}:{call.line} payload matching {model.path}:{model.name}",
                    baseline_failed=bool(base_missing),
                    intervened_failed=bool(after_missing),
                    necessary=bool(base_missing) and not bool(after_missing),
                    sufficient=True,
                    method="SCHEMA_CONTRACT_COUNTERFACTUAL",
                    replay_executed=False,
                )
                c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                comp = (
                    CompetingExplanation(
                        hypothesis_id="H_CLIENT_PAYLOAD_MISSING_REQUIRED_FIELD",
                        location={"path": call.path, "function": call.function, "line": call.line, "operation": f"{call.method} {call.route}"},
                        claim=f"JS/TS caller {call.path}:{call.line} omits required Pydantic field(s) {missing_req} demanded by {model.path}:{model.name}.",
                        causality_class=c_class,
                        counterfactual_eliminates_failure=cf.necessary,
                        masks_upstream_defect=False,
                        authority="PROVEN_REQUIREMENT",
                        supporting_evidence=(
                            f"Client sends literal keys {sorted(sent)}; server schema `{model.name}` requires {missing_req}.",
                        ),
                        counterfactual=cf,
                    ),
                    CompetingExplanation(
                        hypothesis_id="H_SERVER_SCHEMA_OVERCONSTRAINED",
                        location={"path": model.path, "function": model.name, "line": model.line, "operation": f"class {model.name}(BaseModel)"},
                        claim=f"Server schema {model.path}:{model.name} marks {missing_req} required without default; if optional in domain contract, schema is overly strict.",
                        causality_class="NECESSARY",
                        counterfactual_eliminates_failure=True,
                        masks_upstream_defect=False,
                        authority="INFERRED_EXPECTATION",
                        supporting_evidence=(f"Field(s) {missing_req} have no default value in {model.name}.",),
                        discriminating_evidence_needed=(f"Confirm whether {missing_req} must be provided by {call.path} or defaulted on {ep.path}:{ep.function}.",),
                    ),
                )
                explanations.append(CausalExplanation(
                    defect_code="CROSS_LANGUAGE_MISSING_REQUIRED_FIELD",
                    observable_symptom=f"HTTP 422 ValidationError across JS→Python boundary `{call.method} {call.route}` (missing required field(s): {missing_req})",
                    failure_location={"path": ep.path, "function": ep.function, "line": ep.line, "operation": f"{ep.method} {ep.route}"},
                    triggering_condition={
                        "method": call.method, "route": call.route,
                        "client_sent_keys": sorted(sent), "missing_required_fields": missing_req,
                        "server_schema": f"{model.path}:{model.name}",
                    },
                    propagation_chain=(
                        {"role": "ORIGIN", "path": call.path, "function": call.function, "line": call.line, "fact": f"sends literal payload keys {sorted(sent)} to {call.method} {call.route}"},
                        {"role": "CONTRACT", "path": model.path, "function": model.name, "line": model.line, "fact": f"requires field(s) {missing_req} with no default"},
                        {"role": "FAILURE_SITE", "path": ep.path, "function": ep.function, "line": ep.line, "fact": f"FastAPI validates payload against {model.name} and rejects with 422"},
                    ),
                    contributing_factors=(f"Cross-language boundary between {call.language} caller and Python Pydantic schema `{model.name}`.",),
                    violated_invariant=f"Cross-language API contract: every `{call.method} {call.route}` payload must supply all required fields of `{model.name}` ({missing_req}).",
                    contract_authority="PROVEN_REQUIREMENT",
                    root_cause={
                        "path": call.path, "function": call.function, "line": call.line,
                        "operation": _call_line_op(js_sources, call.path, call.line, f"{call.method} {call.route}"),
                        "blame": "CROSS_LANGUAGE_CALLER_SCHEMA_DRIFT",
                        "causality_class": c_class,
                        "distinct_from_failure_site": True,
                        "counterfactual": cf.to_dict(),
                    },
                    competing_explanations=comp,
                    uncertainty_resolution_plan=(
                        f"Confirm whether `{call.path}` should supply {missing_req} or `{model.path}:{model.name}` should declare a default.",
                    ),
                ))

            # 2. Explicit null sent for non-nullable Pydantic field!
            bad_nulls = sorted(
                k for k in null_sent
                if k in model.fields and not model.fields[k].nullable
            )
            if bad_nulls:
                cf_null = CounterfactualVerification(
                    intervention=f"Send non-null value matching `{model.name}` type for {bad_nulls} at {call.path}:{call.line}",
                    baseline_failed=True,
                    intervened_failed=False,
                    necessary=True,
                    sufficient=True,
                    method="SCHEMA_NULLABILITY_COUNTERFACTUAL",
                    replay_executed=False,
                )
                explanations.append(CausalExplanation(
                    defect_code="CROSS_LANGUAGE_NULLABILITY_VIOLATION",
                    observable_symptom=f"HTTP 422 ValidationError: JS/TS caller sends null for non-nullable Python field(s) {bad_nulls}",
                    failure_location={"path": ep.path, "function": ep.function, "line": ep.line, "operation": f"{ep.method} {ep.route}"},
                    triggering_condition={"method": call.method, "route": call.route, "null_fields": bad_nulls, "server_schema": f"{model.path}:{model.name}"},
                    propagation_chain=(
                        {"role": "ORIGIN", "path": call.path, "function": call.function, "line": call.line, "fact": f"explicitly sends null/undefined for {bad_nulls}"},
                        {"role": "FAILURE_SITE", "path": model.path, "function": model.name, "line": model.line, "fact": f"declares {bad_nulls} as non-Optional"},
                    ),
                    contributing_factors=("Cross-language nullability mismatch between JS/TS caller and Python schema.",),
                    violated_invariant=f"Nullability contract: `{model.name}` forbids null for {bad_nulls}.",
                    contract_authority="PROVEN_REQUIREMENT",
                    root_cause={
                        "path": call.path, "function": call.function, "line": call.line,
                        "operation": _call_line_op(js_sources, call.path, call.line, f"{call.method} {call.route}"),
                        "blame": "CROSS_LANGUAGE_CALLER_SCHEMA_DRIFT",
                        "causality_class": "NECESSARY_AND_SUFFICIENT",
                        "distinct_from_failure_site": True,
                        "counterfactual": cf_null.to_dict(),
                    },
                    competing_explanations=(
                        CompetingExplanation(
                            hypothesis_id="H_CLIENT_SENDS_NULL_FOR_NON_OPTIONAL",
                            location={"path": call.path, "function": call.function, "line": call.line},
                            claim=f"Caller {call.path}:{call.line} sends null for non-nullable field(s) {bad_nulls}.",
                            causality_class="NECESSARY_AND_SUFFICIENT",
                            counterfactual_eliminates_failure=True,
                            masks_upstream_defect=False,
                            authority="PROVEN_REQUIREMENT",
                            supporting_evidence=(f"Schema `{model.name}` declares non-Optional types for {bad_nulls}.",),
                            counterfactual=cf_null,
                        ),
                    ),
                    uncertainty_resolution_plan=(),
                ))

    return explanations, unresolved
