"""Public context exports, resolved only when requested.

Importing a leaf module must not initialize unrelated agent workflows.
"""

from importlib import import_module

_EXPORTS = {
    "AnalysisRuntimeContext": ("app.context.runtime", "AnalysisRuntimeContext"),
    "ContextBundle": ("app.context.schemas", "ContextBundle"),
    "ContextEngine": ("app.context.engine", "ContextEngine"),
    "ScanIntelligenceRuntime": ("app.context.runtime", "ScanIntelligenceRuntime"),
    "get_scan_context_engine": ("app.context.runtime", "get_scan_context_engine"),
    "get_scan_runtime": ("app.context.runtime", "get_scan_runtime"),
    "register_scan_runtime": ("app.context.runtime", "register_scan_runtime"),
    "unregister_scan_runtime": ("app.context.runtime", "unregister_scan_runtime"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module, attribute = target
    value = getattr(import_module(module), attribute)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))
