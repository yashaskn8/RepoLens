#!/usr/bin/env python3
"""Read-only candidate inventory of tracked Python; never import application code."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import tokenize


def module_name(path: str) -> str:
    return path.removeprefix("backend/").removesuffix(".py").replace("/", ".").removesuffix(".__init__")


def names(tree: ast.AST) -> Counter:
    result: Counter = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            result[node.id] += 1
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            result[node.attr] += 1
        elif isinstance(node, ast.ImportFrom):
            result.update(alias.name for alias in node.names)
        # Quoted forward annotations are real type references (e.g. Pydantic).
        annotation = None
        if isinstance(node, (ast.arg, ast.AnnAssign)):
            annotation = node.annotation
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotation = node.returns
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            try:
                result.update(names(ast.parse(annotation.value, mode="eval")))
            except SyntaxError:
                pass
    return result


def imports(tree: ast.AST, module: str, package: bool) -> set[str]:
    result: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = module.split(".") if package else module.split(".")[:-1]
                ascend = node.level - 1
                if ascend > len(parts):
                    continue
                if ascend:
                    parts = parts[:-ascend]
                base = ".".join(parts + ([base] if base else []))
            result.add(base)
            result.update(base + "." + alias.name for alias in node.names if alias.name != "*")
    return result


def dead_statements(tree: ast.AST) -> list[int]:
    """Direct siblings after a terminator, not speculative control-flow branches."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        for _, children in ast.iter_fields(node):
            if not isinstance(children, list):
                continue
            terminated = False
            for child in children:
                if not isinstance(child, ast.stmt):
                    continue
                if terminated:
                    lines.add(child.lineno)
                if isinstance(child, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                    terminated = True
    return sorted(lines)


def audit(root: Path, paths: list[str]) -> dict:
    trees, source_lines, failures = {}, {}, []
    configuration = []
    for path in paths:
        file = root / path
        if not file.is_file() or file.is_symlink():
            continue
        if path.endswith(".py"):
            try:
                with tokenize.open(file) as stream:
                    source = stream.read()
                source_lines[path] = len(source.splitlines())
                trees[path] = ast.parse(source, filename=path)
            except (SyntaxError, UnicodeError, OSError) as exc:
                failures.append({"path": path, "line": getattr(exc, "lineno", None), "kind": type(exc).__name__})
        elif file.suffix in {".toml", ".yaml", ".yml", ".sh", ".json", ".ini", ".md"} and file.stat().st_size <= 1_000_000:
            configuration.append(file.read_text(encoding="utf-8", errors="replace"))
    runtime = {p: t for p, t in trees.items() if p.startswith("backend/app/")}
    runtime_refs, other_refs = Counter(), Counter()
    for path, tree in trees.items():
        (runtime_refs if path in runtime else other_refs).update(names(tree))
    modules = {module_name(path): path for path in runtime}
    edges: dict[str, set[str]] = defaultdict(set)
    for module, path in modules.items():
        for target in imports(runtime[path], module, path.endswith("/__init__.py")):
            parts = target.split(".")
            edges[module].update(".".join(parts[:i]) for i in range(1, len(parts) + 1)
                                 if ".".join(parts[:i]) in modules)
    config = "\n".join(configuration)
    roots = {m for m in modules if m == "app.main" or m.endswith(".__main__") or m in config}
    reachable, pending = set(roots), list(roots)
    while pending:
        for target in edges[pending.pop()]:
            if target not in reachable:
                reachable.add(target)
                pending.append(target)
    symbols, dead = [], []
    definitions = 0
    for path, tree in sorted(runtime.items()):
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            definitions += 1
            if (node.name.startswith("__") and node.name.endswith("__")) or runtime_refs[node.name]:
                continue
            category = ("decorated_or_dynamic" if node.decorator_list else
                        "tooling_reference_only" if other_refs[node.name] else "no_observed_identifier_reference")
            symbols.append({"path": path, "line": node.lineno, "name": node.name,
                            "kind": type(node).__name__, "category": category})
        dead.extend({"path": path, "line": line} for line in dead_statements(tree))
    disconnected = [{"path": path, "module": module} for module, path in sorted(modules.items()) if module not in reachable]
    return {
        "scope": "tracked Python; backend/app definition and import inventory",
        "summary": {"python_files_parsed": len(trees), "parse_failures": len(failures),
                    "backend_modules": len(runtime), "backend_lines": sum(source_lines[p] for p in runtime),
                    "definitions": definitions, "possible_entry_modules": len(roots),
                    "module_candidates": len(disconnected), "symbol_candidates": len(symbols),
                    "direct_unreachable_statement_candidates": len(dead)},
        "limitations": ["Identifier counts are not scope-resolved and can miss dead definitions.",
                        "Decorators, protocols, CLI, reflection, configuration and dynamic imports need manual review.",
                        "Configured or documented entry points are possible roots, not proof of invocation.",
                        "Candidates are not deletion instructions."],
        "parse_failures": failures,
        "possible_entry_modules": sorted(roots),
        "modules_without_static_root_path": disconnected,
        "symbol_candidates": sorted(symbols, key=lambda item: (item["path"], item["line"])),
        "unreachable_statements": dead,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=args.root)
    paths = sorted(path for path in raw.decode("utf-8").split("\0") if path)
    report = audit(args.root, paths)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    for item in report["unreachable_statements"][:40]:
        print(f"Direct unreachable candidate: {item['path']}:{item['line']}")
    for item in report["parse_failures"]:
        print(f"Parse failure: {item['path']}:{item['line']} ({item['kind']})")
    if any(item["path"].startswith("backend/app/") for item in report["parse_failures"]):
        raise SystemExit("Backend application parse failures must be investigated.")
    if report["unreachable_statements"]:
        raise SystemExit("Direct unreachable backend statements must be resolved.")


if __name__ == "__main__":
    main()
