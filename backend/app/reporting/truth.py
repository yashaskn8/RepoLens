"""Shared report-only classification; approval is not machine verification."""


def is_machine_verified_patch(patch) -> bool:
    """Require consistent lifecycle and machine verdict; never infer missing data."""
    report = patch.verification_report
    return (
        patch.status in {"VERIFIED", "APPROVED"}
        and patch.machine_verdict == "PASSED"
        and isinstance(report, dict)
        and report.get("status") == "PASSED"
    )
