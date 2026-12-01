"""Multi-agent analysis package with lazy graph exports.

Operator checkpoint initialization must not import the entire analysis graph,
provider stack, scanners or repository services.
"""
from __future__ import annotations

from app.agents.checkpointer import get_analysis_checkpointer, get_sqlite_checkpointer
from app.agents.state import AnalysisState

__all__ = [
    "AnalysisState",
    "build_analysis_graph",
    "get_analysis_checkpointer",
    "get_sqlite_checkpointer",
    "run_analysis_workflow",
]


def __getattr__(name: str):
    if name in {"build_analysis_graph", "run_analysis_workflow"}:
        from app.agents import graph

        value = getattr(graph, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
