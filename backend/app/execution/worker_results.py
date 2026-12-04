"""Validate scanner result bytes against an independently established worker binding."""

from hashlib import sha256
import json
import math
from typing import Mapping

from app.execution.snapshot_handoff import _unique_object, identity
from app.execution.worker_contracts import WorkerRequest, require_digest
from app.schemas.static_finding import ScannerResult, ToolStatus

MAX_SCANNER_RESULT_BYTES = 32 * 1024 * 1024
_SCANNER_NAMES = {"semgrep": "semgrep", "trivy": "trivy", "osv": "osv-scanner"}


def verify_scanner_result(
    payload: bytes,
    *,
    request: WorkerRequest,
    result_sha256: str,
    scanner_artifacts: Mapping[str, str],
    source_coverage: str,
) -> ScannerResult:
    """Accept a completed result only for the caller's verified result digest and source."""
    try:
        require_digest(result_sha256)
        if request.profile != "scanner" or request.scanner not in _SCANNER_NAMES:
            raise ValueError
        required_assets = {"binary_sha256", "config_sha256"}
        if request.scanner in {"osv", "trivy"}:
            required_assets.add("database_sha256")
        if scanner_artifacts.keys() != required_assets:
            raise ValueError
        for digest in scanner_artifacts.values():
            require_digest(digest)
        if source_coverage not in {"PARTIAL", "REGULAR_BLOBS_ONLY"}:
            raise ValueError
        if not 0 < len(payload) <= MAX_SCANNER_RESULT_BYTES or sha256(payload).hexdigest() != result_sha256:
            raise ValueError
        document = json.loads(payload, object_pairs_hook=_unique_object)
        if not isinstance(document, dict):
            raise ValueError
        result = document.pop("result")
        expected = {
            "identity": identity(request.tenant, request.job, request.repository, request.commit),
            "run_id": request.run_id,
            "snapshot_sha256": request.digest,
            "coverage": source_coverage,
            "scanner_artifacts": dict(scanner_artifacts),
            "production_certification": False,
        }
        if document != expected or document["production_certification"] is not False:
            raise ValueError
        if not isinstance(result, dict) or "findings" not in result:
            raise ValueError
        parsed = ScannerResult.model_validate(result)
        tool = _SCANNER_NAMES[request.scanner]
        if (parsed.status != ToolStatus.COMPLETED or parsed.error_message is not None
                or parsed.tool != tool or not math.isfinite(parsed.execution_time_ms)
                or any(finding.tool != tool for finding in parsed.findings)):
            raise ValueError
        return parsed
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("Scanner result is invalid or does not match the admitted work") from None
