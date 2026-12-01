"""Multi-agent analysis package with lazy public exports.

The checkpoint operator entrypoint does not initialize the agent graph or
import model/provider/scanner dependencies before schema setup.
"""
from __future__ import annotations

from importlib import import_module

_EXPORTS = {
    "AnalysisState": ("app.agents.state", "AnalysisState"),
    "build_analysis_graph": ("app.agents.graph", "build_analysis_graph"),
    "get_analysis_checkpointer": ("app.agents.checkpointer", "get_analysis_checkpointer"),
    "get_sqlite_checkpointer": ("app.agents.checkpointer", "get_sqlite_checkpointer"),
    "run_analysis_workflow": ("app.agents.graph", "run_analysis_workflow"),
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
