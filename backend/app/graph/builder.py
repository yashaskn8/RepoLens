"""Deterministic graph builder constructing RepositoryGraph from structural AST manifest evidence."""

import builtins
import collections
import os
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

from app.analysis.store import EvidenceStore
from app.graph.imports import python_module_paths, resolve_exact_python_module
from app.graph.repository_graph import RepositoryGraph
from app.graph.schemas import EdgeKind, NodeKind
from app.ingestion.schemas import RepositoryManifest, SymbolKind

_PYTHON_BUILTINS = frozenset(dir(builtins))
_PYTHON_STDLIB_MODULES = frozenset(getattr(sys, "stdlib_module_names", ()))
_PYTHON_BUILTIN_TYPES: Dict[str, type] = {
    "list": list, "dict": dict, "set": set, "frozenset": frozenset,
    "tuple": tuple, "str": str, "bytes": bytes, "bytearray": bytearray,
    "int": int, "float": float, "bool": bool, "deque": collections.deque,
}
_JS_TS_GLOBALS = frozenset({
    "Array", "Object", "Math", "JSON", "Promise", "console", "Number", "String",
    "Boolean", "Map", "Set", "WeakMap", "WeakSet", "Error", "TypeError",
    "RangeError", "SyntaxError", "parseInt", "parseFloat", "isNaN", "isFinite",
    "setTimeout", "clearTimeout", "setInterval", "clearInterval", "fetch",
    "URL", "URLSearchParams", "Date", "RegExp", "Symbol", "BigInt",
    "encodeURIComponent", "decodeURIComponent", "require", "Buffer", "process",
})


def _is_test_file(path: str) -> bool:
    """Determine if a file path is a test file by standard conventions."""
    normalized = path.replace("\\", "/").lower()
    base = os.path.basename(normalized)

    if (
        normalized.startswith(("tests/", "test/", "__tests__/"))
        or "/tests/" in normalized
        or "/test/" in normalized
        or "/__tests__/" in normalized
    ):
        return True

    return bool(
        base.startswith("test_")
        or base.endswith(("_test.py", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx"))
    )


def _infer_tested_file_path(test_path: str) -> Optional[str]:
    """Infer the production file path targeted by a test file."""
    normalized = test_path.replace("\\", "/")
    base = os.path.basename(normalized)

    if base.startswith("test_"):
        target_base = base[5:]
    elif base.endswith("_test.py"):
        target_base = base[:-8] + ".py"
    elif ".test." in base:
        target_base = base.replace(".test.", ".")
    elif ".spec." in base:
        target_base = base.replace(".spec.", ".")
    else:
        return None

    return target_base


def _resolve_python_module_to_file(
    module_str: str,
    source_file: str,
    all_file_paths: Set[str],
) -> Optional[str]:
    """Deterministically resolve a Python module string to a concrete file path in repository."""
    if not module_str:
        return None

    if any(path in all_file_paths for path in python_module_paths(module_str, source_file)):
        return resolve_exact_python_module(module_str, source_file, all_file_paths)
    if module_str.startswith("."):
        return None

    # Graph discovery can surface a unique suffix match. Proofs use only exact paths.
    module_path = module_str.replace(".", "/")
    matching = [
        f for f in all_file_paths
        if f.endswith(f"/{module_path}.py") or f.endswith(f"/{module_path}/__init__.py") or f == f"{module_path}.py"
    ]
    if len(matching) == 1:
        return matching[0]

    return None


def _resolve_js_ts_module_to_file(
    source_str: str,
    source_file: str,
    all_file_paths: Set[str],
) -> Optional[str]:
    """Deterministically resolve a JS/TS relative or alias import string to a concrete file path."""
    if not source_str:
        return None

    source_dir = os.path.dirname(source_file)

    # Relative imports starting with ./ or ../ or .
    if source_str.startswith(("./", "../", ".")):
        norm_path = os.path.normpath(os.path.join(source_dir, source_str)).replace("\\", "/")
        extensions = [".ts", ".tsx", ".js", ".jsx", ".d.ts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"]
        for ext in extensions:
            cand = f"{norm_path}{ext}"
            if cand in all_file_paths:
                return cand
        if norm_path in all_file_paths:
            return norm_path
        return None

    # Resolve conventional Next.js/TypeScript @/ aliases without inventing
    # a target when multiple projects expose the same suffix. Include JSX
    # files and TSX/JSX index modules that the earlier resolver omitted.
    alias = source_str[2:] if source_str.startswith("@/") else source_str
    if not alias:
        return None
    suffixes = (
        ".ts", ".tsx", ".js", ".jsx",
        "/index.ts", "/index.tsx", "/index.js", "/index.jsx",
    )
    matching = [
        file_path
        for file_path in all_file_paths
        if file_path == alias
        or file_path.endswith(f"/{alias}")
        or any(file_path.endswith(f"/{alias}{ext}") for ext in suffixes)
    ]
    if len(matching) == 1:
        return matching[0]

    return None


def build_repository_graph(
    manifest: RepositoryManifest,
    evidence_store: Optional[EvidenceStore] = None,
) -> RepositoryGraph:
    """Deterministically build canonical RepositoryGraph using three-pass node & edge wiring."""
    graph = RepositoryGraph()
    all_file_paths = {f.path.replace("\\", "/") for f in manifest.files}
    schemas_by_name: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    for file_entry in manifest.files:
        clean_path = file_entry.path.replace("\\", "/")
        for symbol in file_entry.symbols:
            schema_fields = symbol.details.get("schema_fields") if symbol.kind == SymbolKind.CLASS else None
            if schema_fields:
                schemas_by_name.setdefault(symbol.name, []).append((clean_path, schema_fields))

    def resolve_schema_fields(schema_name: Any, route_file: str, inline: Any) -> Dict[str, Any]:
        if isinstance(inline, dict) and inline:
            return inline
        candidates = schemas_by_name.get(str(schema_name or ""), [])
        if len(candidates) == 1:
            return candidates[0][1]
        route_parts = route_file.split("/")
        ranked = sorted(
            candidates,
            key=lambda item: -sum(a == b for a, b in zip(route_parts, item[0].split("/"))),
        )
        return ranked[0][1] if ranked else {}

    # Index functions, methods, classes, and imports for fast deterministic resolution
    functions_by_file: Dict[str, Dict[str, List[Tuple[int, str]]]] = {}
    imports_by_file: Dict[str, List[Dict[str, Any]]] = {}
    classes_by_file: Dict[str, List[Tuple[str, int, int, List[str]]]] = {}
    methods_by_class: Dict[str, Dict[str, Dict[str, List[Tuple[int, str]]]]] = {}
    files_by_basename: Dict[str, List[str]] = {}
    for fp in all_file_paths:
        if not _is_test_file(fp):
            files_by_basename.setdefault(os.path.basename(fp), []).append(fp)

    # =========================================================================
    # PASS 1: Register ALL Nodes First
    # =========================================================================
    for file_entry in manifest.files:
        clean_path = file_entry.path.replace("\\", "/")
        file_node_id = f"file:{clean_path}"
        is_test = _is_test_file(clean_path)

        functions_by_file[clean_path] = {}
        imports_by_file[clean_path] = []
        classes_by_file[clean_path] = []
        methods_by_class[clean_path] = {}

        if is_test:
            test_node_id = f"test:{clean_path}"
            graph.add_node(
                node_id=test_node_id,
                kind=NodeKind.TEST,
                label=os.path.basename(clean_path),
                file_path=clean_path,
                start_line=1,
                end_line=file_entry.lines_count,
                metadata={"lines_count": file_entry.lines_count, "language": file_entry.language},
            )

        graph.add_node(
            node_id=file_node_id,
            kind=NodeKind.FILE,
            label=clean_path,
            file_path=clean_path,
            start_line=1,
            end_line=file_entry.lines_count,
            metadata={
                "language": file_entry.language,
                "size_bytes": file_entry.size_bytes,
                "lines_count": file_entry.lines_count,
                "is_binary": file_entry.is_binary,
                "is_test": is_test,
            },
        )

        for sym in file_entry.symbols:
            if sym.kind in (SymbolKind.FASTAPI_ROUTE, SymbolKind.EXPRESS_ROUTE):
                http_method = str(sym.details.get("http_method", "GET")).upper()
                route_path = str(sym.details.get("path", "/"))
                route_node_id = f"route:{http_method}:{route_path}"
                request_schema = sym.details.get("request_schema")
                request_schema_fields = resolve_schema_fields(
                    request_schema,
                    clean_path,
                    sym.details.get("request_schema_fields"),
                )

                graph.add_node(
                    node_id=route_node_id,
                    kind=NodeKind.ROUTE,
                    label=f"{http_method} {route_path}",
                    file_path=clean_path,
                    start_line=sym.start_line,
                    end_line=sym.end_line,
                    metadata={
                        "http_method": http_method,
                        "path": route_path,
                        "framework": "fastapi" if sym.kind == SymbolKind.FASTAPI_ROUTE else "express",
                        "handler_name": sym.name,
                        "request_schema": request_schema,
                        "request_schema_fields": request_schema_fields,
                    },
                )

                handler_sym_id = f"symbol:{clean_path}:FUNCTION:{sym.name}:{sym.start_line}"
                graph.add_node(
                    node_id=handler_sym_id,
                    kind=NodeKind.SYMBOL,
                    label=sym.name,
                    file_path=clean_path,
                    start_line=sym.start_line,
                    end_line=sym.end_line,
                    metadata={"kind": "FUNCTION", "route_handler": True},
                )
                handler_name = sym.details.get("handler") or sym.name
                functions_by_file[clean_path].setdefault(handler_name, []).append((sym.start_line, handler_sym_id))

            elif sym.kind in (SymbolKind.FETCH_CALL, SymbolKind.AXIOS_CALL):
                if is_test or sym.details.get("statically_resolvable") is False or not sym.details.get("url"):
                    continue
                target_url = str(sym.details.get("url", "/"))
                http_method = str(sym.details.get("http_method", "GET")).upper()
                client_type = "axios" if sym.kind == SymbolKind.AXIOS_CALL else "fetch"
                req_node_id = f"req:{clean_path}:{sym.start_line}:{http_method}:{target_url}"

                graph.add_node(
                    node_id=req_node_id,
                    kind=NodeKind.FRONTEND_REQUEST,
                    label=f"{http_method} {target_url}",
                    file_path=clean_path,
                    start_line=sym.start_line,
                    end_line=sym.end_line,
                    metadata={
                        "http_method": http_method,
                        "url": target_url,
                        "client": client_type,
                        "body_shape": sym.details.get("body_shape"),
                    },
                )

            else:
                sym_node_id = f"symbol:{clean_path}:{sym.kind.value}:{sym.name}:{sym.start_line}"
                graph.add_node(
                    node_id=sym_node_id,
                    kind=NodeKind.SYMBOL,
                    label=sym.name,
                    file_path=clean_path,
                    start_line=sym.start_line,
                    end_line=sym.end_line,
                    metadata={"kind": sym.kind.value, "details": sym.details},
                )

                if sym.kind in (SymbolKind.FUNCTION, SymbolKind.METHOD, SymbolKind.CLASS):
                    functions_by_file[clean_path].setdefault(sym.name, []).append((sym.start_line, sym_node_id))
                    if sym.kind == SymbolKind.CLASS:
                        superclasses = list(sym.details.get("superclasses") or [])
                        classes_by_file[clean_path].append((sym.name, sym.start_line, sym.end_line, superclasses))
                        methods_by_class[clean_path].setdefault(sym.name, {})
                elif sym.kind == SymbolKind.IMPORT:
                    imports_by_file[clean_path].append(sym.details or {})

        # Map each METHOD symbol to its tightest enclosing CLASS in the same file
        file_classes = classes_by_file[clean_path]
        if file_classes:
            for sym in file_entry.symbols:
                if sym.kind == SymbolKind.METHOD:
                    sym_node_id = f"symbol:{clean_path}:{sym.kind.value}:{sym.name}:{sym.start_line}"
                    owners = [
                        (end_l - start_l, cls_name)
                        for cls_name, start_l, end_l, _ in file_classes
                        if start_l <= sym.start_line <= end_l
                    ]
                    if owners:
                        _, owner_cls = min(owners)
                        methods_by_class[clean_path][owner_cls].setdefault(sym.name, []).append(
                            (sym.start_line, sym_node_id)
                        )

    for fw in manifest.frameworks:
        dep_node_id = f"dep:{fw.name.lower()}"
        graph.add_node(
            node_id=dep_node_id,
            kind=NodeKind.DEPENDENCY,
            label=fw.name,
            metadata={"version": fw.version, "evidence": fw.evidence},
        )

    # =========================================================================
    # PASS 2: Wire Structural, Containment, and Import Edges
    # =========================================================================
    for file_entry in manifest.files:
        clean_path = file_entry.path.replace("\\", "/")
        file_node_id = f"file:{clean_path}"
        is_test = _is_test_file(clean_path)

        if is_test:
            graph.add_edge(file_node_id, f"test:{clean_path}", EdgeKind.CONTAINS)

            # Test -> Tested File Edge (O(1) basename lookup)
            inferred_target_base = _infer_tested_file_path(clean_path)
            if inferred_target_base:
                for cand_f in files_by_basename.get(inferred_target_base, ()):
                    graph.add_edge(
                        source_id=f"test:{clean_path}",
                        target_id=f"file:{cand_f}",
                        kind=EdgeKind.TESTS,
                        metadata={"inferred": True},
                    )

        # File -> Dependency Edges
        if clean_path.endswith(("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod")):
            for fw in manifest.frameworks:
                graph.add_edge(
                    source_id=file_node_id,
                    target_id=f"dep:{fw.name.lower()}",
                    kind=EdgeKind.DEPENDS_ON,
                    metadata={"framework": True},
                )

        # Symbol & Route Edges
        for sym in file_entry.symbols:
            if sym.kind in (SymbolKind.FASTAPI_ROUTE, SymbolKind.EXPRESS_ROUTE):
                http_method = str(sym.details.get("http_method", "GET")).upper()
                route_path = str(sym.details.get("path", "/"))
                route_node_id = f"route:{http_method}:{route_path}"
                handler_sym_id = f"symbol:{clean_path}:FUNCTION:{sym.name}:{sym.start_line}"

                graph.add_edge(file_node_id, route_node_id, EdgeKind.CONTAINS)
                graph.add_edge(file_node_id, handler_sym_id, EdgeKind.CONTAINS)
                graph.add_edge(handler_sym_id, route_node_id, EdgeKind.EXPOSES_ROUTE)

            elif sym.kind in (SymbolKind.FETCH_CALL, SymbolKind.AXIOS_CALL):
                if is_test or sym.details.get("statically_resolvable") is False or not sym.details.get("url"):
                    continue
                target_url = str(sym.details.get("url", "/"))
                http_method = str(sym.details.get("http_method", "GET")).upper()
                req_node_id = f"req:{clean_path}:{sym.start_line}:{http_method}:{target_url}"
                graph.add_edge(file_node_id, req_node_id, EdgeKind.CONTAINS)

            else:
                sym_node_id = f"symbol:{clean_path}:{sym.kind.value}:{sym.name}:{sym.start_line}"
                graph.add_edge(file_node_id, sym_node_id, EdgeKind.CONTAINS)

                if sym.kind == SymbolKind.IMPORT:
                    imp_details = sym.details or {}
                    resolved_targets: Set[str] = set()
                    if file_entry.language == "python":
                        if imp_details.get("is_from") and imp_details.get("module"):
                            tf = _resolve_python_module_to_file(imp_details["module"], clean_path, all_file_paths)
                            if tf and tf != clean_path:
                                resolved_targets.add(tf)
                        for mod_name in (imp_details.get("modules") or {}).values():
                            tf = _resolve_python_module_to_file(mod_name, clean_path, all_file_paths)
                            if tf and tf != clean_path:
                                resolved_targets.add(tf)
                        if not resolved_targets and not imp_details and sym.name:
                            tf = _resolve_python_module_to_file(sym.name, clean_path, all_file_paths)
                            if tf and tf != clean_path:
                                resolved_targets.add(tf)
                    elif "source" in imp_details:
                        tf = _resolve_js_ts_module_to_file(str(imp_details["source"]), clean_path, all_file_paths)
                        if tf and tf != clean_path:
                            resolved_targets.add(tf)
                    elif not imp_details and sym.name:
                        tf = _resolve_js_ts_module_to_file(sym.name, clean_path, all_file_paths)
                        if tf and tf != clean_path:
                            resolved_targets.add(tf)
                    for target_f in sorted(resolved_targets):
                        graph.add_edge(
                            source_id=file_node_id,
                            target_id=f"file:{target_f}",
                            kind=EdgeKind.IMPORTS,
                            metadata={"imported_symbol": sym.name},
                        )

    # =========================================================================
    # PASS 3: Deterministic Function / Method / Class CALLS Edges
    # =========================================================================
    def _ensure_external_dep(dep_name: str, file_node_id: str) -> str:
        dep_root = dep_name.split(".", 1)[0].strip()
        dep_id = f"dep:{dep_root.lower()}"
        if not graph.get_node(dep_id):
            graph.add_node(
                node_id=dep_id,
                kind=NodeKind.DEPENDENCY,
                label=dep_root,
                metadata={"external_import": True, "stdlib": dep_root in _PYTHON_STDLIB_MODULES},
            )
        graph.add_edge(file_node_id, dep_id, EdgeKind.DEPENDS_ON, metadata={"imported": dep_name})
        return dep_id

    def _resolve_symbol_in_file(
        target_file: str,
        sym_name: str,
        *,
        depth: int = 0,
        visited: Optional[Set[Tuple[str, str]]] = None,
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Resolve a symbol in target_file, following up to 3 re-export hops (cycle-safe).

        Returns (node_id, defining_file, ambiguous_reason).
        """
        seen = visited if visited is not None else set()
        key = (target_file, sym_name)
        if key in seen or depth > 3:
            return None, None, None
        seen.add(key)
        candidates = functions_by_file.get(target_file, {}).get(sym_name, [])
        if len(candidates) == 1:
            return candidates[0][1], target_file, None
        if len(candidates) > 1:
            return None, None, "ambiguous_imported_target_functions"
        # Follow explicit re-exports (e.g. __init__.py or index.ts barrels)
        for reexp in imports_by_file.get(target_file, ()):
            reexp_names = reexp.get("imported_names", {})
            if sym_name not in reexp_names:
                continue
            orig = reexp_names[sym_name]
            next_file: Optional[str] = None
            if reexp.get("is_from"):
                mod_str = reexp.get("module", "")
                next_file = _resolve_python_module_to_file(mod_str, target_file, all_file_paths)
                if next_file is None and mod_str:
                    sub_mod = f"{mod_str}.{orig}" if not mod_str.endswith(".") else f"{mod_str}{orig}"
                    next_file = _resolve_python_module_to_file(sub_mod, target_file, all_file_paths)
            elif "source" in reexp:
                next_file = _resolve_js_ts_module_to_file(reexp.get("source", ""), target_file, all_file_paths)
            if next_file:
                nid, dfile, amb = _resolve_symbol_in_file(next_file, orig, depth=depth + 1, visited=seen)
                if nid or amb:
                    return nid, dfile, amb
        return None, None, None

    def _resolve_class_method(file_path: str, cls_name: str, method_name: str, visited: Optional[Set[Tuple[str, str]]] = None) -> Optional[str]:
        seen = visited if visited is not None else set()
        key = (file_path, cls_name)
        if key in seen:
            return None
        seen.add(key)
        cands = methods_by_class.get(file_path, {}).get(cls_name, {}).get(method_name, [])
        if len(cands) == 1:
            return cands[0][1]
        for c_name, _, _, bases in classes_by_file.get(file_path, ()):
            if c_name == cls_name:
                for base in bases:
                    base_leaf = base.rsplit(".", 1)[-1]
                    hit = _resolve_class_method(file_path, base_leaf, method_name, seen)
                    if hit:
                        return hit
        return None

    for file_entry in manifest.files:
        clean_path = file_entry.path.replace("\\", "/")
        file_node_id = f"file:{clean_path}"
        file_imports = imports_by_file.get(clean_path, [])
        file_classes = classes_by_file.get(clean_path, [])
        is_python = (file_entry.language or "").lower() == "python"
        is_jsts = (file_entry.language or "").lower() in {"javascript", "typescript", "tsx", "jsx"}
        unresolved_calls: List[Dict[str, Any]] = []
        resolved_internal_calls = 0
        resolved_builtin_calls = 0
        resolved_external_calls = 0

        for call in file_entry.calls:
            # 1. Identify caller node ID
            caller_id = file_node_id
            if call.caller_name and call.caller_start_line:
                caller_kind = call.caller_kind or "FUNCTION"
                cand_caller_id = f"symbol:{clean_path}:{caller_kind}:{call.caller_name}:{call.caller_start_line}"
                if graph.get_node(cand_caller_id):
                    caller_id = cand_caller_id
                else:
                    fallback_id = f"symbol:{clean_path}:FUNCTION:{call.caller_name}:{call.caller_start_line}"
                    if graph.get_node(fallback_id):
                        caller_id = fallback_id

            resolved_target_id: Optional[str] = None
            resolution_type: Optional[str] = None
            imported_from_file: Optional[str] = None
            unresolved_reason: Optional[str] = None
            classified_non_internal: Optional[str] = None  # "builtin" | "external"

            # 2. Case A: Simple identifier call (e.g. helper(), verify_token(), MyClass())
            if call.callee_base is None:
                for imp_info in file_imports:
                    imported_names = imp_info.get("imported_names", {})
                    if call.callee_name in imported_names:
                        orig_sym_name = imported_names[call.callee_name]
                        target_file: Optional[str] = None
                        mod_str = ""
                        if imp_info.get("is_from"):
                            mod_str = imp_info.get("module", "")
                            target_file = _resolve_python_module_to_file(mod_str, clean_path, all_file_paths)
                        elif "source" in imp_info:
                            mod_str = imp_info.get("source", "")
                            target_file = _resolve_js_ts_module_to_file(mod_str, clean_path, all_file_paths)

                        if target_file and target_file in functions_by_file:
                            nid, dfile, amb = _resolve_symbol_in_file(target_file, orig_sym_name)
                            if nid:
                                resolved_target_id = nid
                                resolution_type = "imported"
                                imported_from_file = dfile
                                break
                            elif amb:
                                unresolved_reason = amb
                                break
                        elif target_file is None and mod_str:
                            # Explicitly imported from stdlib or declared external package
                            if is_python and not mod_str.startswith("."):
                                _ensure_external_dep(mod_str, file_node_id)
                                classified_non_internal = "external"
                                break
                            elif is_jsts and not mod_str.startswith((".", "@/")):
                                _ensure_external_dep(mod_str, file_node_id)
                                classified_non_internal = "external"
                                break

                # If not resolved via import, check same-file definition
                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    local_candidates = functions_by_file.get(clean_path, {}).get(call.callee_name, [])
                    if len(local_candidates) == 1:
                        resolved_target_id = local_candidates[0][1]
                        resolution_type = "same_file"
                    elif len(local_candidates) > 1:
                        unresolved_reason = "ambiguous_local_functions"

                # Language builtins (Python builtins / ECMAScript globals)
                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    if (is_python and call.callee_name in _PYTHON_BUILTINS) or (is_jsts and call.callee_name in _JS_TS_GLOBALS):
                        classified_non_internal = "builtin"

            # 3. Case B: Member expression call (e.g. utils.formatText(), self.helper(), math.sqrt())
            elif call.callee_base is not None:
                # 3a. self / cls / super() method resolution inside enclosing class
                if is_python and call.callee_base in {"self", "cls", "super()"} and file_classes:
                    owners = [
                        (end_l - start_l, cls_name, bases)
                        for cls_name, start_l, end_l, bases in file_classes
                        if start_l <= call.line_number <= end_l
                    ]
                    if owners:
                        _, owner_cls, owner_bases = min(owners)
                        if call.callee_base == "super()":
                            for base in owner_bases:
                                hit = _resolve_class_method(clean_path, base.rsplit(".", 1)[-1], call.callee_name)
                                if hit:
                                    resolved_target_id = hit
                                    resolution_type = "super_method"
                                    break
                            if not resolved_target_id and (not owner_bases or call.callee_name.startswith("__")):
                                classified_non_internal = "builtin"
                        else:
                            hit = _resolve_class_method(clean_path, owner_cls, call.callee_name)
                            if hit:
                                resolved_target_id = hit
                                resolution_type = "self_method"

                # 3b. Imported module or package alias (including dotted stdlib/external like os.path.join)
                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    base_root = call.callee_base.split(".", 1)[0]
                    for imp_info in file_imports:
                        target_file = None
                        ext_mod: Optional[str] = None
                        modules = imp_info.get("modules", {})
                        imported_names = imp_info.get("imported_names", {})
                        if call.callee_base in modules:
                            mod_str = modules[call.callee_base]
                            target_file = _resolve_python_module_to_file(mod_str, clean_path, all_file_paths)
                            if target_file is None and not mod_str.startswith("."):
                                ext_mod = mod_str
                        elif base_root in modules:
                            mod_str = modules[base_root]
                            full_mod = mod_str + call.callee_base[len(base_root):]
                            target_file = _resolve_python_module_to_file(full_mod, clean_path, all_file_paths)
                            if target_file is None and not mod_str.startswith("."):
                                ext_mod = full_mod
                        elif imp_info.get("is_from") and base_root in imported_names:
                            mod_str = imp_info.get("module", "")
                            orig = imported_names[base_root]
                            # Check submodule import first: `from humanize import i18n` -> `humanize/i18n.py`
                            sub_mod = f"{mod_str}.{orig}" if mod_str and not mod_str.endswith(".") else f"{mod_str}{orig}"
                            sub_file = _resolve_python_module_to_file(sub_mod, clean_path, all_file_paths)
                            if sub_file and sub_file in functions_by_file:
                                target_file = sub_file
                            else:
                                target_file = _resolve_python_module_to_file(mod_str, clean_path, all_file_paths)
                                if target_file and orig in methods_by_class.get(target_file, {}):
                                    hit = _resolve_class_method(target_file, orig, call.callee_name)
                                    if hit:
                                        resolved_target_id = hit
                                        resolution_type = "imported_class_method"
                                        imported_from_file = target_file
                                        break
                                elif target_file is None and mod_str and not mod_str.startswith("."):
                                    ext_mod = f"{mod_str}.{orig}"
                        elif imp_info.get("namespace_import") == call.callee_base:
                            src_str = imp_info.get("source", "")
                            target_file = _resolve_js_ts_module_to_file(src_str, clean_path, all_file_paths)
                            if target_file is None and src_str and not src_str.startswith((".", "@/")):
                                ext_mod = src_str
                        elif is_jsts and (imp_info.get("default_import") == base_root or base_root in imported_names):
                            src_str = imp_info.get("source", "")
                            if src_str and not src_str.startswith((".", "@/")):
                                ext_mod = src_str

                        if target_file and target_file in functions_by_file:
                            nid, dfile, amb = _resolve_symbol_in_file(target_file, call.callee_name)
                            if nid:
                                resolved_target_id = nid
                                resolution_type = "imported_member"
                                imported_from_file = dfile
                                break
                            elif amb:
                                unresolved_reason = "ambiguous_imported_member_functions"
                                break
                        elif ext_mod:
                            _ensure_external_dep(ext_mod, file_node_id)
                            classified_non_internal = "external"
                            break

                # 3c. Same-file class static/class method call (ClassName.method())
                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    if is_python and call.callee_base in methods_by_class.get(clean_path, {}):
                        hit = _resolve_class_method(clean_path, call.callee_base, call.callee_name)
                        if hit:
                            resolved_target_id = hit
                            resolution_type = "class_method"

                # 3d. Direct builtin / global receiver (str.join, dict.fromkeys, Math.max, JSON.stringify)
                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    if is_python and call.callee_base in _PYTHON_BUILTIN_TYPES and hasattr(_PYTHON_BUILTIN_TYPES[call.callee_base], call.callee_name):
                        classified_non_internal = "builtin"
                    elif is_jsts and call.callee_base in _JS_TS_GLOBALS:
                        classified_non_internal = "builtin"

                # 3e. Statically proven receiver_type (literal, constructor, or type annotation — never guessed)
                rec_type = getattr(call, "receiver_type", None)
                if rec_type and not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    if rec_type in _PYTHON_BUILTIN_TYPES and hasattr(_PYTHON_BUILTIN_TYPES[rec_type], call.callee_name):
                        classified_non_internal = "builtin"
                    elif rec_type in methods_by_class.get(clean_path, {}):
                        hit = _resolve_class_method(clean_path, rec_type, call.callee_name)
                        if hit:
                            resolved_target_id = hit
                            resolution_type = "typed_receiver_method"
                    else:
                        rec_root = rec_type.split(".", 1)[0]
                        for imp_info in file_imports:
                            imported_names = imp_info.get("imported_names", {})
                            modules = imp_info.get("modules", {})
                            if rec_type in imported_names:
                                mod_str = imp_info.get("module", "")
                                orig = imported_names[rec_type]
                                tf = _resolve_python_module_to_file(mod_str, clean_path, all_file_paths)
                                if tf:
                                    _, dfile, _ = _resolve_symbol_in_file(tf, orig)
                                    hit = _resolve_class_method(dfile or tf, orig, call.callee_name)
                                    if hit:
                                        resolved_target_id = hit
                                        resolution_type = "typed_imported_method"
                                        imported_from_file = dfile or tf
                                        break
                                elif mod_str and not mod_str.startswith("."):
                                    _ensure_external_dep(mod_str, file_node_id)
                                    classified_non_internal = "external"
                                    break
                            elif rec_root in modules:
                                mod_str = modules[rec_root]
                                tf = _resolve_python_module_to_file(mod_str, clean_path, all_file_paths)
                                if tf and "." in rec_type:
                                    cls_leaf = rec_type.rsplit(".", 1)[-1]
                                    _, dfile, _ = _resolve_symbol_in_file(tf, cls_leaf)
                                    hit = _resolve_class_method(dfile or tf, cls_leaf, call.callee_name)
                                    if hit:
                                        resolved_target_id = hit
                                        resolution_type = "typed_imported_method"
                                        imported_from_file = dfile or tf
                                        break
                                elif tf is None and not mod_str.startswith("."):
                                    _ensure_external_dep(mod_str, file_node_id)
                                    classified_non_internal = "external"
                                    break

                if not resolved_target_id and not unresolved_reason and not classified_non_internal:
                    # Dynamic receiver / unknown class instance method call (e.g. user.save(), res.json())
                    unresolved_reason = "unresolved_receiver_method"

            # 4. Create CALLS edge, record verified builtin/external, or record unresolved metadata
            if resolved_target_id and graph.get_node(resolved_target_id):
                resolved_internal_calls += 1
                graph.add_edge(
                    source_id=caller_id,
                    target_id=resolved_target_id,
                    kind=EdgeKind.CALLS,
                    metadata={
                        "call_site_file": clean_path,
                        "call_site_line": call.line_number,
                        "callee_name": call.callee_name,
                        "callee_expression": call.callee,
                        "resolution": resolution_type,
                        "imported_from": imported_from_file,
                        "deterministic": True,
                    },
                )
            elif classified_non_internal == "builtin":
                resolved_builtin_calls += 1
            elif classified_non_internal == "external":
                resolved_external_calls += 1
            else:
                unresolved_calls.append({
                    "caller_id": caller_id,
                    "call_site_file": clean_path,
                    "call_site_line": call.line_number,
                    "callee": call.callee,
                    "callee_name": call.callee_name,
                    "callee_base": call.callee_base,
                    "reason": unresolved_reason or "unresolved_or_external",
                })

        # Save transparent call resolution telemetry on file node metadata
        file_call_meta: Dict[str, Any] = {
            "resolved_internal_calls": resolved_internal_calls,
            "resolved_builtin_calls": resolved_builtin_calls,
            "resolved_external_calls": resolved_external_calls,
        }
        if unresolved_calls:
            file_call_meta["unresolved_calls"] = unresolved_calls
        graph.update_node_metadata(file_node_id, file_call_meta)

    # =========================================================================
    # PASS 4: Evaluate Cross-Layer Route Contracts (MATCHES_ROUTE)
    # =========================================================================
    graph.evaluate_route_contracts()

    return graph
