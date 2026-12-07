"""Repository Mapper specialist node using deterministic structural facts only."""

from typing import Any, Dict
from app.agents.state import AnalysisState
from app.llm.admission import build_admission_map

_BACKEND_WEB_FRAMEWORKS = frozenset({
    "fastapi", "flask", "django", "express", "fastify", "nestjs",
    "starlette", "quart", "sanic", "litestar", "spring", "tornado",
})
_FRONTEND_UI_FRAMEWORKS = frozenset({
    "react", "next.js", "vue.js", "svelte", "angular", "tailwindcss",
})
_FRONTEND_LANGUAGES = frozenset({"javascript", "typescript", "tsx", "jsx"})
_SYSTEM_LANGUAGES = frozenset({"c", "cpp", "c_header", "rust", "go", "java", "cython"})
_NON_PROD_PATH_SEGMENTS = frozenset({
    "test", "tests", "testing", "doc", "docs", "example", "examples",
    "fixture", "fixtures", "benchmark", "benchmarks", "sample", "samples",
})


def _is_non_production_path(path: str) -> bool:
    if not path:
        return False
    parts = [p.lower() for p in path.replace("\\", "/").split("/") if p]
    return any(p in _NON_PROD_PATH_SEGMENTS or p.startswith("test_") for p in parts[:-1]) or (
        bool(parts) and (parts[-1].startswith("test_") or parts[-1].endswith("_test.py"))
    )


def _filter_production_routes(routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for route in routes:
        file_path = str(route.get("file_path") or (route.get("details") or {}).get("file_path") or "")
        if _is_non_production_path(file_path):
            continue
        result.append(route)
    return result


def _filter_browser_frontend_calls(
    frontend_calls: list[dict[str, Any]],
    languages: dict[str, int],
) -> list[dict[str, Any]]:
    """Retain only corroborating browser-side HTTP calls, never Python HTTP clients."""
    has_js_ts = any(int(languages.get(lang, 0)) > 0 for lang in _FRONTEND_LANGUAGES)
    if not has_js_ts and frontend_calls:
        # Without any JS/TS/TSX source files, HTTP calls cannot be browser frontend requests.
        return []
    result = []
    for call in frontend_calls:
        details = call.get("details") or {}
        if details.get("client_side") == "python_http_client":
            continue
        file_path = str(call.get("file_path") or details.get("file_path") or "")
        if file_path.endswith(".py") or _is_non_production_path(file_path):
            continue
        result.append(call)
    return result


def _repository_archetype(
    *,
    frameworks: list[str],
    routes: list[dict[str, Any]],
    frontend_calls: list[dict[str, Any]],
    languages: dict[str, int] | None = None,
    arch_intel: dict[str, Any] | None = None,
) -> str:
    """Deterministic, language-aware, evidence-weighted repository classification."""
    langs = {str(k).lower(): int(v) for k, v in (languages or {}).items() if int(v) > 0}
    fw_lower = {f.strip().lower() for f in frameworks if str(f).strip()}
    prod_routes = _filter_production_routes(routes)
    browser_calls = _filter_browser_frontend_calls(frontend_calls, langs)

    js_ts_count = sum(langs.get(k, 0) for k in _FRONTEND_LANGUAGES)
    py_count = langs.get("python", 0)
    sys_count = sum(langs.get(k, 0) for k in _SYSTEM_LANGUAGES)
    total_code = py_count + js_ts_count + sys_count

    has_backend_fw = bool(fw_lower & _BACKEND_WEB_FRAMEWORKS)
    has_frontend_fw = bool(fw_lower & _FRONTEND_UI_FRAMEWORKS)
    has_backend_routes = len(prod_routes) > 0
    has_frontend_ui = (js_ts_count > 0) and (has_frontend_fw or len(browser_calls) > 0)

    entrypoints = list((arch_intel or {}).get("entrypoints") or [])
    has_http_ep = any(ep.get("kind") == "http_routes" and not _is_non_production_path(ep.get("path", "")) for ep in entrypoints)
    has_cli_ep = any(
        ep.get("kind") == "module_entrypoint"
        and any(str(ep.get("path", "")).endswith(suf) for suf in ("cli.py", "__main__.py"))
        for ep in entrypoints
    )
    top_modules = list((arch_intel or {}).get("top_modules") or [])
    core_modules = [m for m in top_modules if not _is_non_production_path(str(m.get("module", "")) + "/x.py")]

    # 1. Full-stack web application requires BOTH backend web evidence AND browser UI evidence.
    if (has_backend_routes or has_backend_fw) and has_frontend_ui:
        return "full-stack web application"
    # 2. Backend API or web service requires production routes or explicit backend web framework.
    if has_backend_routes and (has_backend_fw or has_http_ep or py_count > 0 or js_ts_count > 0):
        return "API or backend service"
    if has_backend_fw and not has_frontend_ui:
        return "web service"
    # 3. Frontend web application requires actual JS/TS/TSX source plus UI framework or browser calls.
    if has_frontend_ui and py_count == 0:
        return "frontend application"
    # 4. Multi-language / monorepo platform (significant polyglot footprint across runtimes).
    major_runtimes = sum(1 for c in (py_count, js_ts_count, sys_count) if c >= 25 and total_code > 0 and (c / total_code) >= 0.10)
    if major_runtimes >= 2:
        return "multi-language platform or library"
    # 5. Python library / CLI tool vs JS/TS library.
    if py_count > 0 and js_ts_count == 0:
        if has_cli_ep and len(core_modules) <= 3:
            return "Python CLI tool or library"
        return "Python library or framework"
    if py_count > 0 and js_ts_count > 0:
        if py_count >= js_ts_count * 5:
            return "Python library or framework"
        if js_ts_count >= py_count * 5:
            return "JavaScript/TypeScript library or application"
        return "multi-language repository"
    if js_ts_count > 0:
        return "JavaScript/TypeScript library"
    if total_code == 0:
        return "mixed or uncertain repository"
    return "software repository"


def _deterministic_frameworks(
    configured: list[str],
    routes: list[dict[str, Any]],
) -> list[str]:
    """Augment manifest detection from canonical production route symbol kinds."""
    detected = {str(name) for name in configured if str(name).strip()}
    for route in _filter_production_routes(routes):
        kind = str(getattr(route.get("kind"), "value", route.get("kind", ""))).upper()
        if "FASTAPI" in kind:
            detected.add("FastAPI")
        elif "EXPRESS" in kind:
            detected.add("Express")
    return sorted(detected)


async def run_repository_mapper(state: AnalysisState) -> Dict[str, Any]:
    """Execute Repository Mapper.

    Extracts structural facts from the repository manifest, routes, and frameworks
    without spending a model call on a summary that deterministic metadata proves.
    """
    manifest_summary = state.get("manifest_summary", {})
    languages = state.get("languages", {})
    frameworks = state.get("frameworks", [])
    routes = state.get("routes", [])
    frontend_calls = state.get("frontend_calls", [])
    arch_intel = manifest_summary.get("architecture_intelligence")
    prod_routes = _filter_production_routes(routes)
    browser_calls = _filter_browser_frontend_calls(frontend_calls, languages)
    frameworks = _deterministic_frameworks(frameworks, prod_routes)
    ordered_languages = sorted(languages, key=lambda key: (-int(languages.get(key, 0)), key))
    archetype = _repository_archetype(
        frameworks=frameworks,
        routes=prod_routes,
        frontend_calls=browser_calls,
        languages=languages,
        arch_intel=arch_intel if isinstance(arch_intel, dict) else None,
    )
    overview = (
        f"{archetype.capitalize()} with {manifest_summary.get('total_files', 0)} files; "
        f"languages: {', '.join(ordered_languages) or 'unknown'}; "
        f"frameworks: {', '.join(sorted(frameworks)) or 'none detected'}; "
        f"routes: {len(prod_routes)}; frontend requests: {len(browser_calls)}."
    )
    if isinstance(arch_intel, dict):
        extras: list[str] = []
        top_mods = arch_intel.get("top_modules") or []
        if top_mods:
            mod_text = ", ".join(f"{m['module']} ({m['files']} files)" for m in top_mods[:4])
            extras.append(f"Core modules: {mod_text}")
        hubs = arch_intel.get("dependency_hubs") or []
        if hubs:
            hub_text = ", ".join(f"{h['file_path']} ({h['imported_by_count']} dependents)" for h in hubs[:3])
            extras.append(f"Key dependency hubs: {hub_text}")
        cycle_count = int(arch_intel.get("dependency_cycle_count") or 0)
        if cycle_count > 0:
            extras.append(f"Internal dependency cycles detected: {cycle_count}")
        if extras:
            overview = f"{overview} {'; '.join(extras)}."

    return {
        "architecture_overview": overview,
        "ai_admission": build_admission_map({
            **state,
            "frameworks": frameworks,
            "routes": prod_routes,
            "frontend_calls": browser_calls,
            "architecture_overview": overview,
        }),
        "completed_nodes": ["mapper"],
        "model_executions": [],
        "errors": [],
    }
