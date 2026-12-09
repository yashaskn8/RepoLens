"""Single source of truth for remediation admission and read-only UI capability."""
from app.execution.types import WorkKind
from app.patching.model_free import supports_model_free_patch, supports_model_free_revision, REVISION_COMMAND
from app.planning.model_free import supports_model_free_plan
from app.schemas.enums import VerificationVerdict


def retired_credential_identifier(finding):
    # Older detector versions reported credential IDs as embedded credentials.
    # The current detector excludes these identifiers; require a fresh scan.
    prefix = "iac.security.hardcoded-"
    rule = str(finding.detector_id or finding.rule_id or "").lower()
    return rule.startswith(prefix) and rule[len(prefix):].replace("_", "").replace("-", "").endswith(
        ("credentialid", "credentialdevicetype", "credentialbackedup")
    )


def remediation_capability(finding, *, mode):
    result = {"mode": mode, "research": False, "plan": False, "patch": False,
              "revision": False, "revision_command": None, "reason": None, "guidance": None}
    if retired_credential_identifier(finding):
        result["reason"] = "This historical credential-identifier rule is no longer supported. Rescan the exact revision before remediation."
        return result
    if finding.verification_verdict != VerificationVerdict.CONFIRMED:
        result["reason"] = "Only confirmed findings can enter automated remediation."
        return result
    if mode != "DETERMINISTIC":
        result.update(research=True, plan=True, patch=True, revision=True)
        return result
    plan = supports_model_free_plan(finding)
    # Never synthesize an exact edit for an unsupported rule. Preserve recorded
    # mitigation as guidance, not proof, and provide an explicit review path.
    guidance = finding.mitigation_guidance
    if not isinstance(guidance, str) or not guidance.strip():
        guidance = ("Review the confirmed finding against the pinned repository revision and its recorded evidence. "
                    "Establish the intended behavior, choose a minimal change, and validate affected callers and regression tests "
                    "in a trusted environment. No detector-specific edit has been established.")
    result.update(research=plan and finding.source_tool != "route_contract", plan=plan, patch=supports_model_free_patch(finding),
                  guidance=guidance, revision=supports_model_free_revision(finding),
                  revision_command=REVISION_COMMAND if supports_model_free_revision(finding) else None)
    if not result["patch"]:
        result["reason"] = ("A source-bound plan is available, but no qualified automatic rewrite exists."
                            if plan else "No qualified automatic rewrite or structured plan exists for this detector. Review the recorded guidance and source manually.")
    return result


def remediation_allowed(finding, *, mode, kind, revision=False):
    capability = remediation_capability(finding, mode=mode)
    if revision:
        return capability["revision"]
    return capability.get({
        WorkKind.RESEARCH.value: "research",
        WorkKind.FIX_PLAN.value: "plan",
        WorkKind.PATCH_GENERATION.value: "patch",
    }.get(getattr(kind, "value", kind)), False)
