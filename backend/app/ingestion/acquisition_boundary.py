"""Fail-closed gate for repository acquisition without hard isolation.

The application currently has reactive Git object-store monitoring but no
quota-provisioned workspace or enforced egress transport. Those controls must
not be represented as production hard quotas. Until a trusted boundary is
integrated, production acquisition is unavailable; development retains the
existing explicitly weaker protections.
"""

from __future__ import annotations

from typing import Any


class AcquisitionEnforcementUnavailable(RuntimeError):
    """Production acquisition is disabled because its hard boundary is absent."""

    failure_code = "ACQUISITION_ENFORCEMENT_UNAVAILABLE"

    def __init__(self) -> None:
        super().__init__(
            "Repository acquisition is unavailable: a quota-enforced workspace "
            "and controlled-egress boundary have not been provisioned."
        )


def require_acquisition_boundary(settings: Any) -> None:
    """Prevent production Git acquisition from silently using reactive controls."""
    if not acquisition_boundary_available(settings):
        raise AcquisitionEnforcementUnavailable()


def acquisition_boundary_available(settings: Any) -> bool:
    """Report whether this runtime may admit new repository acquisition work."""
    # The broker can schedule signed, provisioned jobs. The application still
    # needs trusted result transport into its canonical Git snapshot authority.
    return not bool(getattr(settings, "is_production", False))


def require_local_acquisition(settings: Any) -> None:
    """Keep remote Git out of the production application process."""
    if bool(getattr(settings, "is_production", False)):
        raise AcquisitionEnforcementUnavailable()
