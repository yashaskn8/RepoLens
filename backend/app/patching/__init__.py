"""Public patching exports, resolved only when requested.

Importing a leaf module must not initialize unrelated agent workflows.
"""

from importlib import import_module

_EXPORTS = {
    "CriticVerdict": ("app.patching.schemas", "CriticVerdict"),
    "PatchApplyError": ("app.patching.applier", "PatchApplyError"),
    "PatchCriticAgent": ("app.patching.critic", "PatchCriticAgent"),
    "PatchCriticReport": ("app.patching.schemas", "PatchCriticReport"),
    "PatchGeneratorAgent": ("app.patching.agent", "PatchGeneratorAgent"),
    "PatchProposal": ("app.patching.schemas", "PatchProposal"),
    "PatchService": ("app.patching.service", "PatchService"),
    "PatchValidationReport": ("app.patching.schemas", "PatchValidationReport"),
    "PatchValidationStatus": ("app.patching.schemas", "PatchValidationStatus"),
    "PatchVerificationResult": ("app.patching.schemas", "PatchVerificationResult"),
    "PatchVerificationService": ("app.patching.verification", "PatchVerificationService"),
    "PatchWorkflowCoordinator": ("app.patching.workflow", "PatchWorkflowCoordinator"),
    "PatchWorkflowResult": ("app.patching.schemas", "PatchWorkflowResult"),
    "VerificationCheckItem": ("app.patching.schemas", "VerificationCheckItem"),
    "VerificationStatus": ("app.patching.schemas", "VerificationStatus"),
    "apply_patch_hunk": ("app.patching.applier", "apply_patch_hunk"),
    "apply_unified_diff_to_directory": ("app.patching.applier", "apply_unified_diff_to_directory"),
    "parse_diff_files": ("app.patching.validator", "parse_diff_files"),
    "parse_unified_diff": ("app.patching.applier", "parse_unified_diff"),
    "should_escalate_to_critic": ("app.patching.critic", "should_escalate_to_critic"),
    "validate_patch_proposal": ("app.patching.validator", "validate_patch_proposal"),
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
