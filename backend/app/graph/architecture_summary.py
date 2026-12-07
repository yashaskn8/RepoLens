"""Deterministic, evidence-grounded repository architecture summary.

Computes structural module inventory, internal dependency hubs (fan-in),
high-coupling orchestrators (fan-out), internal dependency cycles, and
entrypoints directly from the ingested RepositoryManifest without extra
database or subprocess work.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import PurePosixPath
from typing import Any

from app.ingestion.schemas import FileEntry, RepositoryManifest, SymbolKind

_CODE_LANGUAGES = frozenset({
    "python", "javascript", "typescript", "tsx", "jsx", "go", "rust",
    "java", "kotlin", "c", "cpp", "csharp", "ruby", "php", "swift",
})
_NON_CORE_PREFIXES = frozenset({
    "test", "tests", "testing", "docs", "doc", "examples", "example",
    "benchmarks", "benchmark", ".github", "scripts", "fixtures",
})
_ENTRYPOINT_NAMES = frozenset({
    "__main__.py", "main.py", "app.py", "cli.py", "wsgi.py", "asgi.py",
    "server.py", "manage.py", "main.ts", "index.ts", "server.ts", "main.go",
})


def _module_bucket(path: str) -> str:
    parts = PurePosixPath(path).parts
    if len(parts) <= 1:
        return "(root)"
    if parts[0].lower() in {"src", "lib", "app", "packages", "pkg", "backend", "frontend"} and len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _build_python_module_index(files: list[FileEntry]) -> dict[str, str]:
    index: dict[str, str] = {}
    for entry in files:
        if entry.language != "python" or not entry.path.endswith(".py"):
            continue
        p = entry.path
        candidates = [p]
        for prefix in ("src/", "backend/", "lib/"):
            if p.startswith(prefix):
                candidates.append(p[len(prefix):])
        for cand in candidates:
            if cand.endswith("/__init__.py"):
                mod = cand[:-12].replace("/", ".")
            elif cand == "__init__.py":
                continue
            else:
                mod = cand[:-3].replace("/", ".")
            if mod and mod not in index:
                index[mod] = p
    return index


def _resolve_internal_target(
    entry: FileEntry,
    module_name: str,
    py_index: dict[str, str],
    all_paths: set[str],
) -> str | None:
    if not module_name:
        return None
    if entry.language == "python":
        if module_name.startswith("."):
            dots = len(module_name) - len(module_name.lstrip("."))
            rest = module_name.lstrip(".")
            parent_parts = list(PurePosixPath(entry.path).parts[:-1])
            up = dots - 1
            if up > len(parent_parts):
                return None
            base_parts = parent_parts[: len(parent_parts) - up] if up else parent_parts
            if rest:
                base_parts.extend(rest.split("."))
            joined = "/".join(base_parts)
            for cand in (f"{joined}.py", f"{joined}/__init__.py"):
                if cand in all_paths and cand != entry.path:
                    return cand
            return None
        target = py_index.get(module_name)
        if target and target != entry.path:
            return target
        if "." in module_name:
            parent_mod = module_name.rsplit(".", 1)[0]
            target = py_index.get(parent_mod)
            if target and target != entry.path:
                return target
        return None

    if module_name.startswith("."):
        base_dir = PurePosixPath(entry.path).parent
        raw_parts = list(base_dir.parts) + module_name.split("/")
        norm: list[str] = []
        for part in raw_parts:
            if part in ("", "."):
                continue
            if part == "..":
                if not norm:
                    return None
                norm.pop()
            else:
                norm.append(part)
        joined = "/".join(norm)
        for ext in ("", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.tsx", "/index.js"):
            cand = joined + ext
            if cand in all_paths and cand != entry.path:
                return cand
    return None


def _find_sccs(adjacency: dict[str, set[str]]) -> list[list[str]]:
    """Iterative Kosaraju SCC finder over internal file import edges."""
    visited: set[str] = set()
    finish: list[str] = []
    for start in sorted(adjacency):
        if start in visited:
            continue
        stack: list[tuple[str, bool]] = [(start, False)]
        while stack:
            node, expanded = stack.pop()
            if expanded:
                finish.append(node)
                continue
            if node in visited:
                continue
            visited.add(node)
            stack.append((node, True))
            for nxt in sorted(adjacency.get(node, ()), reverse=True):
                if nxt not in visited:
                    stack.append((nxt, False))
    rev: dict[str, set[str]] = {n: set() for n in adjacency}
    for src, targets in adjacency.items():
        for dst in targets:
            rev.setdefault(dst, set()).add(src)
    assigned: set[str] = set()
    cycles: list[list[str]] = []
    for start in reversed(finish):
        if start in assigned:
            continue
        comp: list[str] = []
        stack2 = [start]
        assigned.add(start)
        while stack2:
            cur = stack2.pop()
            comp.append(cur)
            for prev in sorted(rev.get(cur, ()), reverse=True):
                if prev not in assigned:
                    assigned.add(prev)
                    stack2.append(prev)
        if len(comp) > 1:
            cycles.append(sorted(comp))
    cycles.sort(key=lambda c: (-len(c), c))
    return cycles


def summarize_repository_architecture(
    manifest: RepositoryManifest,
    graph_coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build deterministic repository-wide architectural intelligence."""
    files = list(manifest.files or [])
    code_files = [
        f for f in files
        if not f.is_binary and not f.skipped_reason and (f.language or "").lower() in _CODE_LANGUAGES
    ]
    all_paths = {f.path for f in code_files}
    py_index = _build_python_module_index(code_files)

    module_files: Counter[str] = Counter()
    module_symbols: Counter[str] = Counter()
    module_langs: dict[str, set[str]] = defaultdict(set)
    entrypoints: list[dict[str, str]] = []
    total_symbols = 0

    adjacency: dict[str, set[str]] = {f.path: set() for f in code_files}
    fan_in: Counter[str] = Counter()
    fan_out: Counter[str] = Counter()

    for entry in sorted(code_files, key=lambda item: item.path):
        bucket = _module_bucket(entry.path)
        module_files[bucket] += 1
        sym_count = len(entry.symbols)
        module_symbols[bucket] += sym_count
        total_symbols += sym_count
        if entry.language:
            module_langs[bucket].add(entry.language)

        name = PurePosixPath(entry.path).name
        has_routes = any(s.kind in {SymbolKind.FASTAPI_ROUTE, SymbolKind.EXPRESS_ROUTE} for s in entry.symbols)
        if has_routes:
            entrypoints.append({"path": entry.path, "kind": "http_routes"})
        elif name in _ENTRYPOINT_NAMES and PurePosixPath(entry.path).parts[0].lower() not in _NON_CORE_PREFIXES:
            entrypoints.append({"path": entry.path, "kind": "module_entrypoint"})

        targets: set[str] = set()
        for sym in entry.symbols:
            if sym.kind != SymbolKind.IMPORT:
                continue
            details = sym.details or {}
            raw_modules: list[str] = []
            if isinstance(details.get("source"), str) and details["source"]:
                raw_modules.append(details["source"])
            if isinstance(details.get("module"), str) and details["module"]:
                level = int(details.get("relative_level") or details.get("level") or 0)
                prefix = "." * level if level > 0 and not details["module"].startswith(".") else ""
                base_mod = prefix + details["module"]
                imported_names = details.get("imported_names")
                sub_resolved = False
                if isinstance(imported_names, dict):
                    for src_name in imported_names.values():
                        if isinstance(src_name, str) and src_name and src_name != "*":
                            sub_mod = (base_mod + src_name) if base_mod.endswith(".") else f"{base_mod}.{src_name}"
                            sub_target = _resolve_internal_target(entry, sub_mod, py_index, all_paths)
                            if sub_target:
                                targets.add(sub_target)
                                sub_resolved = True
                if not sub_resolved:
                    raw_modules.append(base_mod)
            raw_mods_field = details.get("modules")
            if isinstance(raw_mods_field, dict):
                mod_iterable = raw_mods_field.values()
            else:
                mod_iterable = raw_mods_field or details.get("imported_modules") or []
            for mod_item in mod_iterable:
                if isinstance(mod_item, str) and mod_item:
                    raw_modules.append(mod_item)
            if not raw_modules and sym.name:
                text = sym.name.strip()
                if text.startswith("from "):
                    parts = text.split()
                    if len(parts) >= 2:
                        raw_modules.append(parts[1])
                elif text.startswith("import "):
                    rest = text[7:].split(" as ", 1)[0]
                    for part in rest.split(","):
                        tok = part.strip()
                        if tok:
                            raw_modules.append(tok)
            for mod_name in raw_modules:
                target = _resolve_internal_target(entry, mod_name, py_index, all_paths)
                if target:
                    targets.add(target)
        adjacency[entry.path] = targets
        fan_out[entry.path] = len(targets)
        for target in targets:
            fan_in[target] += 1

    # Prioritize core code modules ahead of tests/docs/examples in module inventory.
    top_modules = sorted(
        module_files.keys(),
        key=lambda m: (
            1 if m.split("/", 1)[0].lower() in _NON_CORE_PREFIXES else 0,
            -module_files[m],
            m,
        ),
    )[:8]

    hubs = [
        {
            "file_path": path,
            "imported_by_count": count,
            "imports_count": fan_out.get(path, 0),
        }
        for path, count in sorted(fan_in.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        if count > 0
    ]
    orchestrators = [
        {
            "file_path": path,
            "imports_count": count,
            "imported_by_count": fan_in.get(path, 0),
        }
        for path, count in sorted(fan_out.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        if count > 0
    ]
    cycles = _find_sccs(adjacency)
    internal_edges = sum(len(v) for v in adjacency.values())

    return {
        "schema": "architecture-intelligence/1",
        "code_files": len(code_files),
        "total_symbols": total_symbols,
        "internal_import_edges": internal_edges,
        "graph_status": (graph_coverage or {}).get("status", "UNKNOWN"),
        "top_modules": [
            {
                "module": mod,
                "files": module_files[mod],
                "symbols": module_symbols[mod],
                "languages": sorted(module_langs[mod]),
            }
            for mod in top_modules
        ],
        "dependency_hubs": hubs,
        "high_coupling_modules": orchestrators,
        "dependency_cycles": [
            {"files": comp[:10], "size": len(comp)}
            for comp in cycles[:5]
        ],
        "dependency_cycle_count": len(cycles),
        "entrypoints": entrypoints[:10],
    }
