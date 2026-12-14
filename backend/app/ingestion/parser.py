"""Tree-sitter structural parser for Python, JavaScript, TypeScript, and TSX with deterministic call extraction."""

import ast
import hashlib
import re
from collections import Counter
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple
from tree_sitter import Language, Node, Parser
import tree_sitter_javascript as ts_js
import tree_sitter_python as ts_py
import tree_sitter_typescript as ts_ts

from app.ingestion.schemas import ParsedCall, ParsedSymbol, SymbolKind


def compute_symbol_body_fingerprint(node: Optional[Node], source_bytes: bytes) -> str:
    """Compute deterministic, line-shift-independent structural body fingerprint using AST tokens."""
    if node is None:
        return ""
    body_node = node.child_by_field_name("body")
    target_node = body_node if body_node is not None else node

    tokens: List[str] = []

    def collect_tokens(curr: Node):
        # Skip AST comment nodes structurally
        if curr.type in ("comment", "line_comment", "block_comment"):
            return

        # If leaf node (no children), extract token text
        if curr.child_count == 0:
            text = _node_text(curr, source_bytes).strip()
            if text:
                tokens.append(text)
            return

        for child in curr.children:
            collect_tokens(child)

    collect_tokens(target_node)

    if not tokens:
        normalized = _node_text(target_node, source_bytes).strip()
    else:
        normalized = " ".join(tokens)

    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


@lru_cache
def _get_language(lang_name: str) -> Optional[Language]:
    """Retrieve cached tree-sitter Language instance."""
    try:
        if lang_name == "python":
            return Language(ts_py.language())
        elif lang_name == "javascript":
            return Language(ts_js.language())
        elif lang_name == "typescript":
            return Language(ts_ts.language_typescript())
        elif lang_name == "tsx":
            return Language(ts_ts.language_tsx())
    except Exception:
        pass
    return None


def _node_text(node: Optional[Node], source_bytes: bytes) -> str:
    """Extract utf-8 decoded text corresponding to AST node."""
    if node is None:
        return ""
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def _join_route_paths(prefix: str, path: str) -> str:
    """Join framework router prefixes without changing parameter syntax."""
    if not prefix:
        return path or "/"
    if not path or path == "/":
        return prefix.rstrip("/") or "/"
    return f"{prefix.rstrip('/')}/{path.lstrip('/')}"


def python_scope_bindings(statements: list[ast.stmt]) -> Counter[str]:
    """Count lexical binding sites, including deletions and dynamic declarations."""
    bindings: Counter[str] = Counter()
    pending: list[ast.AST] = list(statements)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings[node.name] += 1
            pending.extend(child for child in ast.iter_child_nodes(node) if not isinstance(child, ast.stmt))
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings[node.id] += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bindings.update(alias.asname or alias.name.partition(".")[0] for alias in node.names)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bindings.update(node.names)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            bindings[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bindings[node.rest] += 1
        pending.extend(ast.iter_child_nodes(node))
    return bindings


def _python_contract_metadata(tree: ast.Module) -> tuple[dict[str, str], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Extract FastAPI router prefixes, Pydantic fields, and handler body schemas."""

    router_prefixes: dict[str, str] = {}
    schemas: dict[str, dict[str, Any]] = {}
    handlers: dict[str, dict[str, Any]] = {}

    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, ast.Call) and getattr(value.func, "id", None) == "APIRouter":
                prefix = next(
                    (
                        keyword.value.value
                        for keyword in value.keywords
                        if keyword.arg == "prefix"
                        and isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                    ),
                    "",
                )
                for target in targets:
                    if isinstance(target, ast.Name):
                        router_prefixes[target.id] = prefix

        if isinstance(node, ast.ClassDef):
            bases = {ast.unparse(base).rsplit(".", 1)[-1] for base in node.bases}
            if "BaseModel" not in bases:
                continue
            fields: dict[str, Any] = {}
            for statement in node.body:
                if not isinstance(statement, ast.AnnAssign) or not isinstance(statement.target, ast.Name):
                    continue
                annotation = ast.unparse(statement.annotation)
                required = statement.value is None
                if isinstance(statement.value, ast.Call) and getattr(statement.value.func, "id", None) == "Field":
                    has_default = any(
                        keyword.arg in {"default", "default_factory"}
                        for keyword in statement.value.keywords
                    )
                    positional_default = statement.value.args[0] if statement.value.args else None
                    required = not has_default and (
                        positional_default is None
                        or isinstance(positional_default, ast.Constant) and positional_default.value is Ellipsis
                    )
                elif statement.value is not None:
                    required = isinstance(statement.value, ast.Constant) and statement.value.value is Ellipsis
                fields[statement.target.id] = {"type": annotation, "required": required}
            schemas[node.name] = fields

    # Enrich nested list item contracts using acyclic flat copies so self-referential
    # or mutually recursive Pydantic models never create circular dict references.
    base_schemas = {
        schema_name: {fname: dict(fspec) for fname, fspec in flds.items()}
        for schema_name, flds in schemas.items()
    }
    for fields in schemas.values():
        for field in fields.values():
            match = re.search(r"(?:list|List)\s*\[\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", field["type"])
            if match and match.group(1) in base_schemas:
                field["item_schema"] = match.group(1)
                field["item_fields"] = {
                    fname: dict(fspec) for fname, fspec in base_schemas[match.group(1)].items()
                }

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        request_schema = None
        positional = list(node.args.posonlyargs) + list(node.args.args)
        defaults = [None] * (len(positional) - len(node.args.defaults)) + list(node.args.defaults)
        for argument, default in zip(positional, defaults):
            if argument.annotation is None:
                continue
            annotation = ast.unparse(argument.annotation).split("[")[0].rsplit(".", 1)[-1]
            if annotation not in schemas and argument.arg.lower() not in {"payload", "body", "request_body", "data"}:
                continue
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) in {
                "Depends", "Query", "Header", "Path", "Cookie"
            }:
                continue
            request_schema = annotation
            break
        handlers[node.name] = {
            "request_schema": request_schema,
            "request_schema_fields": schemas.get(request_schema or "", {}),
        }
    return router_prefixes, schemas, handlers


def _js_expression_shape(
    node: Optional[Node],
    source_bytes: bytes,
    bindings: dict[str, Node],
    *,
    seen: Optional[set[str]] = None,
) -> dict[str, Any]:
    """Return a bounded structural request-body shape without evaluating code."""
    if node is None:
        return {"kind": "unknown"}
    seen = set(seen or ())
    if node.type == "parenthesized_expression":
        named = node.named_children
        return _js_expression_shape(named[0] if named else None, source_bytes, bindings, seen=seen)
    if node.type == "identifier":
        name = _node_text(node, source_bytes)
        if name in seen or name not in bindings:
            return {"kind": "unknown", "expression": name[:128]}
        seen.add(name)
        return _js_expression_shape(bindings[name], source_bytes, bindings, seen=seen)
    if node.type == "object":
        properties: dict[str, Any] = {}
        for child in node.named_children:
            if child.type not in {"pair", "property"}:
                continue
            key_node = child.child_by_field_name("key")
            value_node = child.child_by_field_name("value")
            key = _node_text(key_node, source_bytes).strip("\"'")
            if key:
                properties[key] = _js_expression_shape(value_node, source_bytes, bindings, seen=seen)
        return {"kind": "object", "keys": sorted(properties), "properties": properties}
    if node.type == "array":
        items = node.named_children
        item_shape = _js_expression_shape(items[0], source_bytes, bindings, seen=seen) if items else {"kind": "unknown"}
        return {"kind": "array", "item": item_shape}
    if node.type == "call_expression":
        function = node.child_by_field_name("function")
        if _node_text(function, source_bytes) == "JSON.stringify":
            arguments = node.child_by_field_name("arguments")
            named = list(arguments.named_children) if arguments else []
            return _js_expression_shape(named[0] if named else None, source_bytes, bindings, seen=seen)
        if function is not None and function.type == "member_expression":
            prop = function.child_by_field_name("property")
            if _node_text(prop, source_bytes) == "map":
                arguments = node.child_by_field_name("arguments")
                callbacks = [
                    child for child in (arguments.named_children if arguments else [])
                    if child.type == "arrow_function"
                ]
                if callbacks:
                    body = callbacks[0].child_by_field_name("body")
                    return {"kind": "array", "item": _js_expression_shape(body, source_bytes, bindings, seen=seen)}
    return {"kind": "unknown", "expression": _node_text(node, source_bytes)[:128]}


def _parse_python_import_details(node: Node, source_bytes: bytes) -> Dict[str, Any]:
    """Parse structured import details from a Python import node."""
    raw_text = _node_text(node, source_bytes).strip()
    details: Dict[str, Any] = {"raw": raw_text}

    if node.type == "import_from_statement":
        details["is_from"] = True
        module_parts = []
        imported_names: Dict[str, str] = {}  # local_alias -> source_symbol_name

        for child in node.children:
            if child.type == "dotted_name" and "from" in details and "module" not in details:
                details["module"] = _node_text(child, source_bytes)
            elif child.type == "relative_import":
                details["module"] = _node_text(child, source_bytes)
            elif child.type == "dotted_name" and "import" in _node_text(node, source_bytes):
                # Target imported symbol
                name = _node_text(child, source_bytes)
                if "module" in details:
                    imported_names[name] = name
                else:
                    details["module"] = name
            elif child.type == "aliased_import":
                orig_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                orig_name = _node_text(orig_node, source_bytes)
                alias_name = _node_text(alias_node, source_bytes) if alias_node else orig_name
                imported_names[alias_name] = orig_name
            elif child.type == "wildcard_import":
                details["wildcard"] = True

        # Fallback text parsing if AST children were unassigned
        if "module" not in details and "from " in raw_text:
            try:
                after_from = raw_text.split("from ", 1)[1].split(" import ", 1)[0].strip()
                details["module"] = after_from
            except Exception:
                pass

        if not imported_names and " import " in raw_text:
            try:
                after_import = raw_text.split(" import ", 1)[1].strip()
                for item in after_import.split(","):
                    parts = item.strip().split(" as ")
                    if len(parts) == 2:
                        imported_names[parts[1].strip()] = parts[0].strip()
                    elif parts and parts[0]:
                        imported_names[parts[0].strip()] = parts[0].strip()
            except Exception:
                pass

        details["imported_names"] = imported_names

    elif node.type == "import_statement":
        details["is_from"] = False
        modules: Dict[str, str] = {}  # local_alias -> module_name
        for child in node.children:
            if child.type == "dotted_name":
                m_name = _node_text(child, source_bytes)
                modules[m_name] = m_name
            elif child.type == "aliased_import":
                orig_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                orig_name = _node_text(orig_node, source_bytes)
                alias_name = _node_text(alias_node, source_bytes) if alias_node else orig_name
                modules[alias_name] = orig_name

        if not modules and "import " in raw_text:
            try:
                after_import = raw_text.split("import ", 1)[1].strip()
                for item in after_import.split(","):
                    parts = item.strip().split(" as ")
                    if len(parts) == 2:
                        modules[parts[1].strip()] = parts[0].strip()
                    elif parts and parts[0]:
                        modules[parts[0].strip()] = parts[0].strip()
            except Exception:
                pass

        details["modules"] = modules

    return details


def _parse_js_ts_import_details(node: Node, source_bytes: bytes) -> Dict[str, Any]:
    """Parse structured import details from a JS/TS import node."""
    raw_text = _node_text(node, source_bytes).strip()
    details: Dict[str, Any] = {"raw": raw_text, "imported_names": {}}

    # Extract source string (e.g. from './auth')
    for child in node.children:
        if child.type == "string":
            details["source"] = _node_text(child, source_bytes).strip("\"'`")

    # Fallback source extraction
    if "source" not in details and " from " in raw_text:
        try:
            details["source"] = raw_text.split(" from ", 1)[1].strip().strip(";\"'`")
        except Exception:
            pass

    # Extract named, namespace, and default imports
    imported_names: Dict[str, str] = {}
    for child in node.children:
        if child.type == "import_clause":
            for sub in child.children:
                if sub.type == "named_imports":
                    for spec in sub.children:
                        if spec.type == "import_specifier":
                            name_node = spec.child_by_field_name("name")
                            alias_node = spec.child_by_field_name("alias")
                            orig = _node_text(name_node, source_bytes)
                            alias = _node_text(alias_node, source_bytes) if alias_node else orig
                            if orig:
                                imported_names[alias] = orig
                elif sub.type == "namespace_import":
                    for ns_child in sub.children:
                        if ns_child.type == "identifier":
                            details["namespace_import"] = _node_text(ns_child, source_bytes)
                elif sub.type == "identifier":
                    details["default_import"] = _node_text(sub, source_bytes)

    # Fallback text extraction for named imports: import { a, b as c } from '...'
    if not imported_names and "{" in raw_text and "}" in raw_text:
        try:
            inside = raw_text.split("{", 1)[1].split("}", 1)[0]
            for item in inside.split(","):
                parts = item.strip().split(" as ")
                if len(parts) == 2:
                    imported_names[parts[1].strip()] = parts[0].strip()
                elif parts and parts[0]:
                    imported_names[parts[0].strip()] = parts[0].strip()
        except Exception:
            pass

    details["imported_names"] = imported_names
    return details


_BUILTIN_COLLECTION_TYPE_MAP = {
    "list": "list", "List": "list", "Sequence": "list", "MutableSequence": "list",
    "dict": "dict", "Dict": "dict", "Mapping": "dict", "MutableMapping": "dict",
    "set": "set", "Set": "set", "MutableSet": "set", "frozenset": "frozenset", "FrozenSet": "frozenset",
    "tuple": "tuple", "Tuple": "tuple",
    "str": "str", "bytes": "bytes", "bytearray": "bytearray",
    "int": "int", "float": "float", "bool": "bool",
    "deque": "deque", "defaultdict": "dict", "Counter": "dict", "OrderedDict": "dict",
}
_STD_CONSTRUCTORS = frozenset({
    "list", "dict", "set", "tuple", "str", "bytes", "bytearray", "int", "float",
    "frozenset", "deque", "defaultdict", "Counter", "OrderedDict", "Path", "BytesIO", "StringIO",
})


def _normalize_python_type_name(raw_type: str) -> Optional[str]:
    text = (raw_type or "").strip().strip("'\"")
    if not text or text in {"Any", "object", "None"}:
        return None
    if "|" in text:
        parts = [p.strip() for p in text.split("|") if p.strip() not in {"None", ""}]
        if len(parts) == 1:
            text = parts[0]
        else:
            return None
    if text.startswith("Optional[") and text.endswith("]"):
        text = text[9:-1].strip()
    base = text.split("[", 1)[0].strip()
    if "." in base:
        leaf = base.rsplit(".", 1)[-1]
        if leaf in _BUILTIN_COLLECTION_TYPE_MAP:
            return _BUILTIN_COLLECTION_TYPE_MAP[leaf]
        if all(part.isidentifier() for part in base.split(".")):
            return base
        return None
    if base in _BUILTIN_COLLECTION_TYPE_MAP:
        return _BUILTIN_COLLECTION_TYPE_MAP[base]
    if base.isidentifier() and base[0].isupper():
        return base
    return None


_BUILTIN_METHOD_RETURN_TYPES: Dict[Tuple[str, str], str] = {
    **{("str", m): "str" for m in (
        "replace", "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize",
        "casefold", "swapcase", "format", "format_map", "join", "removeprefix",
        "removesuffix", "zfill", "ljust", "rjust", "center", "expandtabs", "translate",
    )},
    ("str", "encode"): "bytes",
    ("str", "split"): "list",
    ("str", "rsplit"): "list",
    ("str", "splitlines"): "list",
    ("str", "partition"): "tuple",
    ("str", "rpartition"): "tuple",
    ("bytes", "decode"): "str",
    **{("bytes", m): "bytes" for m in ("replace", "strip", "lstrip", "rstrip", "lower", "upper", "join")},
    ("bytes", "split"): "list",
    ("bytes", "splitlines"): "list",
    ("list", "copy"): "list",
    ("dict", "copy"): "dict",
    **{("set", m): "set" for m in ("copy", "union", "intersection", "difference", "symmetric_difference")},
}


def _infer_python_expr_type(
    val_node: Optional[Node],
    source_bytes: bytes,
    type_env: Optional[Dict[str, str]] = None,
    self_env: Optional[Dict[str, str]] = None,
    fn_returns: Optional[Dict[str, str]] = None,
    *,
    depth: int = 0,
) -> Optional[str]:
    if val_node is None or depth > 4:
        return None
    ntype = val_node.type
    if ntype == "parenthesized_expression":
        for c in val_node.children:
            if c.type not in ("(", ")"):
                return _infer_python_expr_type(c, source_bytes, type_env, self_env, fn_returns, depth=depth + 1)
        return None
    if ntype in ("list", "list_comprehension"):
        return "list"
    if ntype in ("dictionary", "dictionary_comprehension"):
        return "dict"
    if ntype in ("set", "set_comprehension"):
        return "set"
    if ntype in ("string", "concatenated_string"):
        raw = _node_text(val_node, source_bytes).lstrip()
        return "bytes" if raw.startswith(("b'", 'b"', "B'", 'B"', "rb", "br", "RB", "BR")) else "str"
    if ntype == "tuple":
        return "tuple"
    if ntype == "integer":
        return "int"
    if ntype == "float":
        return "float"
    if ntype == "identifier" and type_env:
        return type_env.get(_node_text(val_node, source_bytes).strip())
    if ntype == "attribute" and self_env:
        txt = _node_text(val_node, source_bytes).strip()
        if txt.startswith("self.") and txt[5:] in self_env:
            return self_env[txt[5:]]
    if ntype == "binary_operator":
        left = val_node.child_by_field_name("left")
        right = val_node.child_by_field_name("right")
        op = val_node.child_by_field_name("operator")
        op_txt = _node_text(op, source_bytes).strip() if op else ""
        if op_txt == "%":
            lt = _infer_python_expr_type(left, source_bytes, type_env, self_env, fn_returns, depth=depth + 1)
            if lt in ("str", "bytes"):
                return lt
        elif op_txt == "+":
            lt = _infer_python_expr_type(left, source_bytes, type_env, self_env, fn_returns, depth=depth + 1)
            rt = _infer_python_expr_type(right, source_bytes, type_env, self_env, fn_returns, depth=depth + 1)
            if lt == "str" or rt == "str":
                return "str"
            if lt == "list" and rt == "list":
                return "list"
    if ntype == "call":
        fn_node = val_node.child_by_field_name("function")
        if fn_node is None:
            return None
        if fn_node.type == "attribute":
            obj_node = fn_node.child_by_field_name("object")
            attr_node = fn_node.child_by_field_name("attribute")
            attr_text = _node_text(attr_node, source_bytes).strip() if attr_node else ""
            obj_type = _infer_python_expr_type(obj_node, source_bytes, type_env, self_env, fn_returns, depth=depth + 1)
            if obj_type and (obj_type, attr_text) in _BUILTIN_METHOD_RETURN_TYPES:
                return _BUILTIN_METHOD_RETURN_TYPES[(obj_type, attr_text)]
        fn_text = _node_text(fn_node, source_bytes).strip()
        if fn_text in _STD_CONSTRUCTORS:
            return _BUILTIN_COLLECTION_TYPE_MAP.get(fn_text, fn_text)
        if fn_returns and fn_text in fn_returns:
            return fn_returns[fn_text]
        leaf = fn_text.rsplit(".", 1)[-1]
        if leaf in _STD_CONSTRUCTORS:
            return _BUILTIN_COLLECTION_TYPE_MAP.get(leaf, leaf)
        if leaf.isidentifier() and leaf[0].isupper() and all(p.isidentifier() for p in fn_text.split(".")):
            return fn_text
    return None


def _extract_param_types(params_node: Optional[Node], source_bytes: bytes) -> Dict[str, str]:
    inferred: Dict[str, str] = {}
    if params_node is None:
        return inferred
    for child in params_node.children:
        if child.type in ("typed_parameter", "typed_default_parameter"):
            type_node = child.child_by_field_name("type")
            name_node = child.child_by_field_name("name")
            if name_node is None:
                name_node = next((c for c in child.children if c.type == "identifier"), None)
            if name_node is not None and type_node is not None:
                norm = _normalize_python_type_name(_node_text(type_node, source_bytes))
                if norm:
                    inferred[_node_text(name_node, source_bytes)] = norm
    return inferred


def _record_python_assignment_types(
    node: Node,
    source_bytes: bytes,
    type_env: Dict[str, str],
    self_env: Optional[Dict[str, str]],
    fn_returns: Optional[Dict[str, str]] = None,
) -> None:
    left_node = node.child_by_field_name("left")
    if left_node is None:
        return
    type_node = node.child_by_field_name("type")
    val_node = node.child_by_field_name("right") or node.child_by_field_name("value")
    inferred = (
        _normalize_python_type_name(_node_text(type_node, source_bytes))
        if type_node is not None else None
    ) or _infer_python_expr_type(val_node, source_bytes, type_env, self_env, fn_returns)
    if not inferred:
        return
    lhs = _node_text(left_node, source_bytes).strip()
    if lhs.isidentifier():
        type_env[lhs] = inferred
    elif self_env is not None and lhs.startswith("self.") and lhs[5:].isidentifier():
        self_env[lhs[5:]] = inferred


def _extract_python_symbols_and_calls(
    root_node: Node,
    source_bytes: bytes,
) -> Tuple[List[ParsedSymbol], List[ParsedCall]]:
    """Extract functions, classes, imports, FastAPI routes, and resolvable call sites from Python AST."""
    symbols: List[ParsedSymbol] = []
    calls: List[ParsedCall] = []
    try:
        tree = ast.parse(source_bytes.decode("utf-8", errors="ignore"))
    except (SyntaxError, ValueError):
        tree = ast.Module(body=[], type_ignores=[])
    router_prefixes, schema_contracts, handler_contracts = _python_contract_metadata(tree)
    fn_return_types: Dict[str, str] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.returns is not None:
            try:
                norm = _normalize_python_type_name(ast.unparse(stmt.returns))
            except Exception:
                norm = None
            if norm:
                fn_return_types[stmt.name] = norm
    module_bindings = python_scope_bindings(tree.body)
    dynamic_globals = {name for node in ast.walk(tree) if isinstance(node, ast.Global) for name in node.names}
    unique_bindings = {name for name, count in module_bindings.items() if count == 1 and name not in dynamic_globals}
    import_aliases = {}
    unique_async_definitions = set()
    if "*" not in module_bindings:
        for statement in tree.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                prefix = ""
                if isinstance(statement, ast.ImportFrom):
                    if statement.level or not statement.module:
                        continue
                    prefix = statement.module + "."
                aliases = {alias.asname: prefix + alias.name for alias in statement.names
                           if alias.asname and alias.asname in unique_bindings}
                if aliases:
                    import_aliases[(statement.lineno, statement.col_offset)] = aliases
            elif isinstance(statement, ast.AsyncFunctionDef) and not statement.decorator_list:
                if statement.name in unique_bindings:
                    unique_async_definitions.add((statement.lineno, statement.name))

    _non_route_receivers = frozenset({
        "mock", "unittest", "mocker", "monkeypatch", "pytest", "patch",
        "cache", "lru_cache", "functools", "os", "sys", "dict",
        "config", "settings", "logger", "logging", "click",
        "respx", "responses", "httpx_mock", "aioresponses", "requests_mock",
        "httpretty", "vcr", "session", "client", "http", "requests",
        "httpx", "urllib", "aiohttp",
    })
    _web_route_receivers = frozenset({
        "app", "router", "api", "api_router", "blueprint", "bp",
        "web", "server", "routes", "v1", "v2",
    })
    _web_framework_imports = frozenset({
        "fastapi", "starlette", "flask", "quart", "sanic",
        "litestar", "bottle", "falcon", "tornado",
    })
    has_web_import = False
    for _stmt in tree.body:
        if isinstance(_stmt, ast.Import):
            for alias in _stmt.names:
                name = (alias.name or "").lower()
                if name.split(".", 1)[0] in _web_framework_imports or name == "aiohttp.web":
                    has_web_import = True
                    break
        elif isinstance(_stmt, ast.ImportFrom):
            mod = (_stmt.module or "").lower()
            if (
                mod.split(".", 1)[0] in _web_framework_imports
                or mod == "aiohttp.web"
                or (mod == "aiohttp" and any(a.name == "web" for a in _stmt.names))
            ):
                has_web_import = True
                break
        if has_web_import:
            break

    def visit(
        node: Node,
        caller_ctx: Optional[Dict[str, Any]] = None,
        type_env: Optional[Dict[str, str]] = None,
        self_env: Optional[Dict[str, str]] = None,
    ):
        if type_env is None:
            type_env = {}
        # 1. Decorated definitions (FastAPI / Flask routes)
        if node.type == "decorated_definition":
            decorators = []
            func_def_node = None
            for child in node.children:
                if child.type == "decorator":
                    decorators.append(_node_text(child, source_bytes))
                elif child.type in ("function_definition", "async_function_definition"):
                    func_def_node = child

            if func_def_node:
                name_node = func_def_node.child_by_field_name("name")
                func_name = _node_text(name_node, source_bytes) if name_node else "unknown"
                start_l = func_def_node.start_point[0] + 1
                end_l = func_def_node.end_point[0] + 1

                for dec in decorators:
                    for method in ("get", "post", "put", "delete", "patch", "options", "head", "api_route"):
                        if f".{method}(" in dec or f".{method} " in dec:
                            raw_receiver = dec.lstrip("@").split("(", 1)[0].rsplit(".", 1)[0].strip()
                            receiver_parts = {p.lower() for p in raw_receiver.split(".") if p}
                            if receiver_parts & _non_route_receivers:
                                continue
                            path = "unknown"
                            explicit_quoted_path = False
                            if "(" in dec:
                                inside = dec[dec.index("(") + 1:].split(")")[0]
                                parts = inside.split(",")
                                if parts and parts[0]:
                                    first_arg = parts[0].strip()
                                    if first_arg.startswith("path="):
                                        first_arg = first_arg[5:].strip()
                                    if len(first_arg) >= 2 and first_arg[0] in ("'", '"') and first_arg[-1] == first_arg[0]:
                                        explicit_quoted_path = True
                                    path = first_arg.strip("\"'")
                            router_name = dec.lstrip("@").split(".", 1)[0].strip()
                            leaf_receiver = raw_receiver.rsplit(".", 1)[-1].lower()
                            is_route_path = path.startswith("/") or (
                                explicit_quoted_path and path == "" and (router_name in router_prefixes or has_web_import)
                            )
                            receiver_is_web = (
                                has_web_import
                                or router_name in router_prefixes
                                or leaf_receiver in _web_route_receivers
                            )
                            if not is_route_path or not receiver_is_web:
                                continue
                            path = _join_route_paths(router_prefixes.get(router_name, ""), path)
                            contract = handler_contracts.get(func_name, {})
                            symbols.append(
                                ParsedSymbol(
                                    name=f"{method.upper()} {path}",
                                    kind=SymbolKind.FASTAPI_ROUTE,
                                    start_line=node.start_point[0] + 1,
                                    end_line=node.end_point[0] + 1,
                                    start_column=node.start_point[1],
                                    end_column=node.end_point[1],
                                    details={
                                        "http_method": method.upper(),
                                        "path": path,
                                        "handler": func_name,
                                        "decorator": dec,
                                        "router_prefix": router_prefixes.get(router_name, ""),
                                        "request_schema": contract.get("request_schema"),
                                        "request_schema_fields": contract.get("request_schema_fields", {}),
                                    },
                                )
                            )

                params_node = func_def_node.child_by_field_name("parameters")
                return_type_node = func_def_node.child_by_field_name("return_type")
                params_text = _node_text(params_node, source_bytes).strip() if params_node else ""
                return_type_text = _node_text(return_type_node, source_bytes).strip() if return_type_node else ""
                fp = compute_symbol_body_fingerprint(func_def_node, source_bytes)

                symbols.append(
                    ParsedSymbol(
                        name=func_name,
                        kind=SymbolKind.FUNCTION,
                        start_line=start_l,
                        end_line=end_l,
                        start_column=func_def_node.start_point[1],
                        end_column=func_def_node.end_point[1],
                        details={
                            "async": func_def_node.type == "async_function_definition",
                            "parameters": params_text,
                            "return_type": return_type_text,
                            "body_fingerprint": fp,
                        },
                    )
                )

                new_ctx = {"name": func_name, "kind": "FUNCTION", "start_line": start_l}
                fn_env = {**type_env, **_extract_param_types(params_node, source_bytes)}
                for child in func_def_node.children:
                    visit(child, new_ctx, fn_env, self_env)
                return

        # 2. Function definition
        elif node.type in ("function_definition", "async_function_definition"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous"
            start_l = node.start_point[0] + 1
            end_l = node.end_point[0] + 1
            kind = SymbolKind.METHOD if (caller_ctx and caller_ctx.get("kind") == "CLASS") else SymbolKind.FUNCTION

            params_node = node.child_by_field_name("parameters")
            return_type_node = node.child_by_field_name("return_type")
            params_text = _node_text(params_node, source_bytes).strip() if params_node else ""
            return_type_text = _node_text(return_type_node, source_bytes).strip() if return_type_node else ""
            fp = compute_symbol_body_fingerprint(node, source_bytes)

            symbols.append(
                ParsedSymbol(
                    name=name,
                    kind=kind,
                    start_line=start_l,
                    end_line=end_l,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details={
                        "async": node.type == "async_function_definition",
                        "parameters": params_text,
                        "return_type": return_type_text,
                        "body_fingerprint": fp,
                    },
                )
            )

            if node.start_point[1] == 0 and (start_l, name) in unique_async_definitions:
                symbols[-1].details["unique_module_coroutine_binding"] = True

            new_ctx = {"name": name, "kind": kind.value, "start_line": start_l}
            fn_env = {**type_env, **_extract_param_types(params_node, source_bytes)}
            for child in node.children:
                visit(child, new_ctx, fn_env, self_env)
            return

        # 3. Class definition
        elif node.type == "class_definition":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous"
            start_l = node.start_point[0] + 1
            end_l = node.end_point[0] + 1
            fp = compute_symbol_body_fingerprint(node, source_bytes)

            # Extract superclasses
            superclasses_node = node.child_by_field_name("superclasses")
            superclasses = []
            if superclasses_node:
                for arg in superclasses_node.children:
                    if arg.type in ("identifier", "attribute"):
                        superclasses.append(_node_text(arg, source_bytes))

            # Extract class body fields / attributes
            body_node = node.child_by_field_name("body")
            fields: Dict[str, str] = {}
            if body_node:
                for child in body_node.children:
                    if child.type == "expression_statement":
                        for sub in child.children:
                            if sub.type in ("assignment", "annotated_assignment"):
                                left_node = sub.child_by_field_name("left")
                                type_node = sub.child_by_field_name("type")
                                val_node = sub.child_by_field_name("value") or sub.child_by_field_name("right")
                                if left_node:
                                    f_name = _node_text(left_node, source_bytes).strip()
                                    f_type = _node_text(type_node, source_bytes).strip() if type_node else (_node_text(val_node, source_bytes).strip() if val_node else "Any")
                                    fields[f_name] = f_type

            symbols.append(
                ParsedSymbol(
                    name=name,
                    kind=SymbolKind.CLASS,
                    start_line=start_l,
                    end_line=end_l,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details={
                        "superclasses": superclasses,
                        "fields": fields,
                        "schema_fields": schema_contracts.get(name, {}),
                        "body_fingerprint": fp,
                    },
                )
            )

            class_self_env: Dict[str, str] = {}
            for f_name, f_type in fields.items():
                norm_t = _normalize_python_type_name(f_type)
                if norm_t:
                    class_self_env[f_name] = norm_t
            if body_node:
                for child in body_node.children:
                    if child.type == "function_definition":
                        m_name = child.child_by_field_name("name")
                        if m_name and _node_text(m_name, source_bytes) == "__init__":
                            init_env = {**type_env, **_extract_param_types(child.child_by_field_name("parameters"), source_bytes)}
                            init_body = child.child_by_field_name("body")
                            if init_body:
                                for stmt in init_body.children:
                                    if stmt.type == "expression_statement":
                                        for sub in stmt.children:
                                            if sub.type in ("assignment", "annotated_assignment"):
                                                _record_python_assignment_types(sub, source_bytes, init_env, class_self_env, fn_return_types)
            new_ctx = {"name": name, "kind": "CLASS", "start_line": start_l}
            for child in node.children:
                visit(child, new_ctx, dict(type_env), class_self_env)
            return

        # 4. Imports
        elif node.type in ("import_statement", "import_from_statement"):
            import_text = _node_text(node, source_bytes).strip()
            import_details = _parse_python_import_details(node, source_bytes)
            aliases = import_aliases.get((node.start_point[0] + 1, node.start_point[1]))
            if aliases:
                import_details["unique_module_aliases"] = aliases

            symbols.append(
                ParsedSymbol(
                    name=import_text,
                    kind=SymbolKind.IMPORT,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details=import_details,
                )
            )

        # 4b. Track sound local / self type bindings from annotations and literals
        elif node.type in ("assignment", "annotated_assignment"):
            _record_python_assignment_types(node, source_bytes, type_env, self_env, fn_return_types)

        # 5. Call expressions
        elif node.type == "call":
            fn_node = node.child_by_field_name("function")

            # Python server/client HTTP calls (requests/httpx/client.*) are recorded
            # as ParsedCall sites below, never as browser-side FETCH_CALL symbols.
            # Extract general function/method call
            if fn_node:
                if fn_node.type == "identifier":
                    fn_name = _node_text(fn_node, source_bytes)
                    calls.append(
                        ParsedCall(
                            callee=fn_name,
                            callee_name=fn_name,
                            callee_base=None,
                            line_number=node.start_point[0] + 1,
                            column_number=node.start_point[1],
                            caller_name=caller_ctx["name"] if caller_ctx else None,
                            caller_kind=caller_ctx["kind"] if caller_ctx else None,
                            caller_start_line=caller_ctx["start_line"] if caller_ctx else None,
                        )
                    )
                elif fn_node.type == "attribute":
                    obj_node = fn_node.child_by_field_name("object")
                    attr_node = fn_node.child_by_field_name("attribute")
                    obj_text = _node_text(obj_node, source_bytes)
                    attr_text = _node_text(attr_node, source_bytes)
                    rec_type = _infer_python_expr_type(obj_node, source_bytes, type_env, self_env, fn_return_types)
                    calls.append(
                        ParsedCall(
                            callee=f"{obj_text}.{attr_text}" if obj_text and attr_text else attr_text,
                            callee_name=attr_text,
                            callee_base=obj_text or None,
                            line_number=node.start_point[0] + 1,
                            column_number=node.start_point[1],
                            caller_name=caller_ctx["name"] if caller_ctx else None,
                            caller_kind=caller_ctx["kind"] if caller_ctx else None,
                            caller_start_line=caller_ctx["start_line"] if caller_ctx else None,
                            receiver_type=rec_type,
                        )
                    )

        for child in node.children:
            visit(child, caller_ctx, type_env, self_env)

    visit(root_node)
    return symbols, calls


def _extract_js_ts_symbols_and_calls(
    root_node: Node,
    source_bytes: bytes,
) -> Tuple[List[ParsedSymbol], List[ParsedCall]]:
    """Extract functions, classes, imports, express routes, and resolvable call sites from JS/TS AST."""
    symbols: List[ParsedSymbol] = []
    calls: List[ParsedCall] = []
    bindings: dict[str, Node] = {}

    def collect_bindings(node: Node) -> None:
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node is not None and name_node.type == "identifier" and value_node is not None:
                bindings[_node_text(name_node, source_bytes)] = value_node
        for child in node.children:
            collect_bindings(child)

    collect_bindings(root_node)

    def visit(node: Node, caller_ctx: Optional[Dict[str, Any]] = None):
        # 1. Function Declarations
        if node.type in ("function_declaration", "generator_function_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous"
            start_l = node.start_point[0] + 1
            end_l = node.end_point[0] + 1

            params_node = node.child_by_field_name("parameters")
            return_type_node = node.child_by_field_name("return_type")
            params_text = _node_text(params_node, source_bytes).strip() if params_node else ""
            return_type_text = _node_text(return_type_node, source_bytes).strip() if return_type_node else ""
            fp = compute_symbol_body_fingerprint(node, source_bytes)

            symbols.append(
                ParsedSymbol(
                    name=name,
                    kind=SymbolKind.FUNCTION,
                    start_line=start_l,
                    end_line=end_l,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details={
                        "parameters": params_text,
                        "return_type": return_type_text,
                        "body_fingerprint": fp,
                    },
                )
            )

            new_ctx = {"name": name, "kind": "FUNCTION", "start_line": start_l}
            for child in node.children:
                visit(child, new_ctx)
            return

        # 2. Class Declarations
        elif node.type in ("class_declaration", "class"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous"
            start_l = node.start_point[0] + 1
            end_l = node.end_point[0] + 1
            fp = compute_symbol_body_fingerprint(node, source_bytes)

            heritage_node = None
            for ch in node.children:
                if ch.type in ("class_heritage", "heritage"):
                    heritage_node = ch
                    break
            heritage_text = _node_text(heritage_node, source_bytes).strip() if heritage_node else ""

            body_node = node.child_by_field_name("body")
            fields: Dict[str, str] = {}
            if body_node:
                for child in body_node.children:
                    if child.type in ("field_definition", "public_field_definition", "property_definition"):
                        prop_name_node = child.child_by_field_name("name") or child.child_by_field_name("property")
                        type_node = child.child_by_field_name("type")
                        if prop_name_node:
                            p_name = _node_text(prop_name_node, source_bytes).strip()
                            p_type = _node_text(type_node, source_bytes).strip() if type_node else "any"
                            fields[p_name] = p_type

            symbols.append(
                ParsedSymbol(
                    name=name,
                    kind=SymbolKind.CLASS,
                    start_line=start_l,
                    end_line=end_l,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details={"heritage": heritage_text, "fields": fields, "body_fingerprint": fp},
                )
            )

            new_ctx = {"name": name, "kind": "CLASS", "start_line": start_l}
            for child in node.children:
                visit(child, new_ctx)
            return

        # 3. Method Definitions
        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous_method"
            start_l = node.start_point[0] + 1
            end_l = node.end_point[0] + 1
            fp = compute_symbol_body_fingerprint(node, source_bytes)

            params_node = node.child_by_field_name("parameters")
            return_type_node = node.child_by_field_name("return_type")
            params_text = _node_text(params_node, source_bytes).strip() if params_node else ""
            return_type_text = _node_text(return_type_node, source_bytes).strip() if return_type_node else ""

            symbols.append(
                ParsedSymbol(
                    name=name,
                    kind=SymbolKind.METHOD,
                    start_line=start_l,
                    end_line=end_l,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details={
                        "parameters": params_text,
                        "return_type": return_type_text,
                        "body_fingerprint": fp,
                    },
                )
            )

            new_ctx = {"name": name, "kind": "METHOD", "start_line": start_l}
            for child in node.children:
                visit(child, new_ctx)
            return

        # 4. Variable declarations with arrow functions / function expressions
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if val_node and val_node.type in ("arrow_function", "function_expression"):
                name = _node_text(name_node, source_bytes) if name_node else "anonymous"
                start_l = node.start_point[0] + 1
                end_l = node.end_point[0] + 1
                fp = compute_symbol_body_fingerprint(val_node, source_bytes)

                symbols.append(
                    ParsedSymbol(
                        name=name,
                        kind=SymbolKind.FUNCTION,
                        start_line=start_l,
                        end_line=end_l,
                        start_column=node.start_point[1],
                        end_column=node.end_point[1],
                        details={"arrow_function": val_node.type == "arrow_function", "body_fingerprint": fp},
                    )
                )

                new_ctx = {"name": name, "kind": "FUNCTION", "start_line": start_l}
                for child in node.children:
                    visit(child, new_ctx)
                return

        # 5. Imports
        elif node.type in ("import_statement", "import_declaration", "export_statement"):
            import_text = _node_text(node, source_bytes).strip()
            import_details = _parse_js_ts_import_details(node, source_bytes)

            # Re-exports with an explicit source are module dependencies;
            # local/default export declarations are not imports.
            if node.type != "export_statement" or import_details.get("source"):
                symbols.append(
                ParsedSymbol(
                    name=import_text,
                    kind=SymbolKind.IMPORT,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    start_column=node.start_point[1],
                    end_column=node.end_point[1],
                    details=import_details,
                ))

        # 6. Call Expressions
        elif node.type == "call_expression":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")

            if fn_node:
                # Direct calls: fetch(...), axios(...), or regular identifier calls
                if fn_node.type == "identifier":
                    fn_name = _node_text(fn_node, source_bytes)
                    if fn_name == "fetch":
                        url_arg = "unknown"
                        statically_resolvable = False
                        http_method = "GET"  # fetch() defaults to GET
                        body_shape = None
                        if args_node and args_node.children:
                            for arg in args_node.children:
                                if arg.type in ("string", "template_string", "string_fragment", "identifier"):
                                    url_arg = _node_text(arg, source_bytes).strip("\"'`")
                                    statically_resolvable = (
                                        arg.type != "identifier"
                                        and ("$" + "{") not in url_arg
                                    )
                                    break
                            # Extract HTTP method from options object: fetch(url, { method: 'POST' })
                            for arg in args_node.children:
                                if arg.type == "object":
                                    for prop in arg.children:
                                        if prop.type == "shorthand_property_identifier":
                                            # A shorthand method key is dynamic; no GET claim.
                                            if _node_text(prop, source_bytes) == "method":
                                                http_method = "UNKNOWN"
                                        if prop.type in ("pair", "property"):
                                            key_node = prop.child_by_field_name("key")
                                            val_node = prop.child_by_field_name("value")
                                            if key_node and val_node:
                                                key_text = _node_text(key_node, source_bytes).strip("\"'")
                                                if key_text == "method":
                                                    val_text = _node_text(val_node, source_bytes).strip("\"'`")
                                                    http_method = (
                                                        val_text.upper()
                                                        if val_node.type == "string"
                                                        and val_text.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
                                                        else "UNKNOWN"
                                                    )
                                                elif key_text == "body":
                                                    body_shape = _js_expression_shape(val_node, source_bytes, bindings)
                                    break  # Only inspect first object argument
                        symbols.append(
                            ParsedSymbol(
                                name=f"fetch({url_arg})",
                                kind=SymbolKind.FETCH_CALL,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                start_column=node.start_point[1],
                                end_column=node.end_point[1],
                                details={
                                    "target": url_arg,
                                    "url": url_arg,
                                    "http_method": http_method,
                                    "body_shape": body_shape,
                                    "statically_resolvable": statically_resolvable,
                                },
                            )
                        )
                    elif fn_name == "axios":
                        # Axios accepts a URL plus options or a single config object.
                        # Preserve explicit methods and never invent GET for dynamic methods.
                        target_url = "unknown"
                        statically_resolvable = False
                        http_method = "GET"
                        named_args = list(args_node.named_children) if args_node else []
                        for position, arg in enumerate(named_args):
                            if position == 0 and arg.type in ("string", "template_string", "identifier"):
                                target_url = _node_text(arg, source_bytes).strip("\"'").strip(chr(96))
                                statically_resolvable = (
                                    arg.type != "identifier" and ("$" + "{") not in target_url
                                )
                            if arg.type != "object":
                                continue
                            for prop in arg.named_children:
                                if prop.type != "pair":
                                    continue
                                key_node = prop.child_by_field_name("key")
                                value_node = prop.child_by_field_name("value")
                                if key_node is None or value_node is None:
                                    continue
                                key = _node_text(key_node, source_bytes).strip("\"'")
                                value = _node_text(value_node, source_bytes).strip("\"'").strip(chr(96))
                                if key == "url" and position == 0:
                                    target_url = value
                                    statically_resolvable = (
                                        value_node.type in ("string", "template_string")
                                        and ("$" + "{") not in value
                                    )
                                elif key == "method":
                                    http_method = (
                                        value.upper()
                                        if value_node.type == "string"
                                        and value.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
                                        else "UNKNOWN"
                                    )
                        symbols.append(
                            ParsedSymbol(
                                name=f"axios({target_url})",
                                kind=SymbolKind.AXIOS_CALL,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                start_column=node.start_point[1],
                                end_column=node.end_point[1],
                                details={
                                    "callee": "axios",
                                    "target": target_url,
                                    "url": target_url,
                                    "http_method": http_method,
                                    "statically_resolvable": statically_resolvable,
                                },
                            )
                        )
                    else:
                        # Regular function call
                        calls.append(
                            ParsedCall(
                                callee=fn_name,
                                callee_name=fn_name,
                                callee_base=None,
                                line_number=node.start_point[0] + 1,
                                column_number=node.start_point[1],
                                caller_name=caller_ctx["name"] if caller_ctx else None,
                                caller_kind=caller_ctx["kind"] if caller_ctx else None,
                                caller_start_line=caller_ctx["start_line"] if caller_ctx else None,
                            )
                        )

                # Member calls: obj.method(...)
                elif fn_node.type == "member_expression":
                    obj_node = fn_node.child_by_field_name("object")
                    prop_node = fn_node.child_by_field_name("property")
                    obj_text = _node_text(obj_node, source_bytes) if obj_node else ""
                    prop_text = _node_text(prop_node, source_bytes) if prop_node else ""

                    # Axios and common imported HTTP client wrappers.
                    is_http_client = (
                        obj_text == "axios"
                        or obj_text.lower() in {"api", "http", "apiclient", "httpclient", "requestclient"}
                        or obj_text.lower().endswith(("apiclient", "httpclient", "requestclient"))
                    )
                    if is_http_client and prop_text in ("get", "post", "put", "delete", "patch", "request"):
                        target_url = "unknown"
                        statically_resolvable = False
                        named_args = list(args_node.named_children) if args_node else []
                        if named_args:
                            for arg in named_args:
                                if arg.type in ("string", "template_string", "string_fragment", "identifier"):
                                    target_url = _node_text(arg, source_bytes).strip("\"'`")
                                    statically_resolvable = arg.type != "identifier"
                                    break
                        http_method = prop_text.upper() if prop_text != "request" else "GET"
                        if prop_text == "request" and named_args and named_args[0].type == "object":
                            for prop in named_args[0].named_children:
                                if prop.type != "pair":
                                    continue
                                key_node = prop.child_by_field_name("key")
                                value_node = prop.child_by_field_name("value")
                                if key_node is None or value_node is None:
                                    continue
                                key = _node_text(key_node, source_bytes).strip("\"'")
                                value = _node_text(value_node, source_bytes).strip("\"'").strip(chr(96))
                                if key == "url":
                                    target_url = value
                                    statically_resolvable = (
                                        value_node.type in {"string", "template_string"}
                                        and ("$" + "{") not in value
                                    )
                                elif key == "method":
                                    http_method = (
                                        value.upper()
                                        if value_node.type == "string"
                                        and value.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
                                        else "UNKNOWN"
                                    )
                        body_shape = (
                            _js_expression_shape(named_args[1], source_bytes, bindings)
                            if prop_text in {"post", "put", "patch"} and len(named_args) > 1
                            else None
                        )
                        symbols.append(
                            ParsedSymbol(
                                name=f"axios.{prop_text}({target_url})",
                                kind=SymbolKind.AXIOS_CALL,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                start_column=node.start_point[1],
                                end_column=node.end_point[1],
                                details={
                                    "callee": f"{obj_text}.{prop_text}",
                                    "target": target_url,
                                    "url": target_url,
                                    "http_method": http_method,
                                    "body_shape": body_shape,
                                    "statically_resolvable": statically_resolvable,
                                },
                            )
                        )
                    # Express routes
                    elif prop_text.lower() in ("get", "post", "put", "delete", "patch", "use", "all") and (
                        obj_text in ("app", "router", "apiRouter", "server", "routes") or obj_text.endswith("Router")
                    ):
                        path = "unknown"
                        if args_node and args_node.children:
                            for arg in args_node.children:
                                if arg.type in ("string", "template_string", "string_fragment"):
                                    path = _node_text(arg, source_bytes).strip("\"'`")
                                    break
                        symbols.append(
                            ParsedSymbol(
                                name=f"{prop_text.upper()} {path}",
                                kind=SymbolKind.EXPRESS_ROUTE,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                start_column=node.start_point[1],
                                end_column=node.end_point[1],
                                details={"http_method": prop_text.upper(), "path": path, "callee": f"{obj_text}.{prop_text}"},
                            )
                        )
                    else:
                        # General member call
                        calls.append(
                            ParsedCall(
                                callee=f"{obj_text}.{prop_text}" if obj_text and prop_text else prop_text,
                                callee_name=prop_text,
                                callee_base=obj_text or None,
                                line_number=node.start_point[0] + 1,
                                column_number=node.start_point[1],
                                caller_name=caller_ctx["name"] if caller_ctx else None,
                                caller_kind=caller_ctx["kind"] if caller_ctx else None,
                                caller_start_line=caller_ctx["start_line"] if caller_ctx else None,
                            )
                        )

        for child in node.children:
            visit(child, caller_ctx)

    visit(root_node)
    return symbols, calls


def parse_file_with_calls(
    file_path: str,
    language: str,
    source_bytes: bytes,
) -> Tuple[List[ParsedSymbol], List[ParsedCall]]:
    """Parse source file using Tree-sitter, returning both extracted symbols and function call sites."""
    lang_obj = _get_language(language)
    if not lang_obj:
        return [], []

    try:
        parser = Parser(lang_obj)
        tree = parser.parse(source_bytes)
        root = tree.root_node

        if language == "python":
            return _extract_python_symbols_and_calls(root, source_bytes)
        elif language in ("javascript", "typescript", "tsx"):
            return _extract_js_ts_symbols_and_calls(root, source_bytes)
    except Exception:
        pass

    return [], []


def parse_syntax_tree(language: str, source_bytes: bytes) -> Optional[Node]:
    """Return a Tree-sitter root for supported source without executing repository code."""
    lang_obj = _get_language(language)
    if not lang_obj:
        return None
    try:
        return Parser(lang_obj).parse(source_bytes).root_node
    except Exception:
        return None


def parse_file(file_path: str, language: str, source_bytes: bytes) -> List[ParsedSymbol]:
    """Parse source file using Tree-sitter and return list of extracted symbols (backward-compatible)."""
    symbols, _ = parse_file_with_calls(file_path, language, source_bytes)
    return symbols
