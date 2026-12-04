"""Bounded literal import locations, never package execution or suffix guessing."""

import posixpath

from app.ingestion.schemas import SymbolKind


def python_module_paths(module: str, source_path: str) -> tuple[str, ...]:
    """Enumerate exact repository paths for an absolute or relative Python import."""
    if not module:
        return ()
    dots = len(module) - len(module.lstrip("."))
    parts = module[dots:].split(".") if module[dots:] else []
    if any(not part.isidentifier() for part in parts):
        return ()
    if dots:
        package = source_path.split("/")[:-1]
        if dots > len(package):
            return ()
        parts = package[:len(package) - dots + 1] + parts
    base = "/".join(parts)
    return (base + ".py", base + "/__init__.py") if base else ()


def resolve_exact_python_module(module: str, source_path: str, paths: set[str]) -> str | None:
    matches = [path for path in python_module_paths(module, source_path) if path in paths]
    if len(matches) != 1:
        return None
    target = matches[0]
    parts = target.split("/")[:-1]
    # A parent that can resolve to an ordinary file cannot prove a package import.
    if any("/".join(parts[:i]) + ".py" in paths for i in range(1, len(parts) + 1)):
        return None
    return target


def import_paths(file, *, limit: int = 64) -> list[str]:
    paths = set()
    for symbol in file.symbols:
        if symbol.kind != SymbolKind.IMPORT:
            continue
        details = symbol.details
        if file.language == "python":
            modules = [details.get("module", "")] if details.get("is_from") else list(details.get("modules", {}).values())
            for module in modules:
                if not module or not isinstance(module, str):
                    continue
                paths.update(python_module_paths(module, file.path))
        else:
            source = details.get("source", "")
            if isinstance(source, str) and source.startswith(("./", "../")):
                base = posixpath.join(posixpath.dirname(file.path), source)
                paths.update(base + ext for ext in ("", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"))
        if len(paths) >= limit:
            break
    normalized = {posixpath.normpath(path) for path in paths}
    return sorted(path for path in normalized if not path.startswith(("../", "/")) and "\\" not in path and len(path) <= 2048)[:limit]
