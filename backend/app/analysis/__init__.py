"""Public analysis exports, resolved only when requested.

Importing a leaf module must not initialize unrelated agent workflows.
"""

from importlib import import_module

_EXPORTS = {
    "ToolStatus": ("app.analysis.schemas", "ToolStatus"),
    "StaticFinding": ("app.analysis.schemas", "StaticFinding"),
    "ScannerResult": ("app.analysis.schemas", "ScannerResult"),
    "BaseScannerAdapter": ("app.analysis.base", "BaseScannerAdapter"),
    "ScannerOutputError": ("app.analysis.base", "ScannerOutputError"),
    "SemgrepAdapter": ("app.analysis.adapters", "SemgrepAdapter"),
    "TrivyAdapter": ("app.analysis.adapters", "TrivyAdapter"),
    "OSVScannerAdapter": ("app.analysis.adapters", "OSVScannerAdapter"),
    "EvidenceStore": ("app.analysis.store", "EvidenceStore"),
    "RepositoryIntelligenceService": ("app.analysis.service", "RepositoryIntelligenceService"),
    "get_intelligence_service": ("app.analysis.service", "get_intelligence_service"),
    "ChangeDiffEngine": ("app.analysis.diff_engine", "ChangeDiffEngine"),
    "get_diff_engine": ("app.analysis.diff_engine", "get_diff_engine"),
    "ChangeImpactEngine": ("app.analysis.impact_engine", "ChangeImpactEngine"),
    "get_impact_engine": ("app.analysis.impact_engine", "get_impact_engine"),
    "ChangeReviewVerifier": ("app.analysis.review_verifier", "ChangeReviewVerifier"),
    "get_review_verifier": ("app.analysis.review_verifier", "get_review_verifier"),
    "ChangeReviewAgent": ("app.analysis.reviewer", "ChangeReviewAgent"),
    "get_change_reviewer": ("app.analysis.reviewer", "get_change_reviewer"),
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
