"""Run one leased repository scan using a provisioned worker and signed delivery."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from typing import Literal
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.core.config import Settings
from app.execution.context import assert_current_claim
from app.execution.snapshot_handoff import MAX_BUNDLE_BYTES, _unique_object, identity, materialize_snapshot
from app.execution.worker_contracts import (
    IsolationBrokerError, WorkerExecutionProvider, WorkerRequest, _binding_digest, _canonical, require_digest,
)
from app.execution.worker_results import MAX_SCANNER_RESULT_BYTES, verify_scanner_result
from app.schemas.static_finding import ScannerResult

_DELIVERY_DOMAIN = b"repolens.worker-delivery.v1\n"
_ENVELOPE_BYTES = 8192


def delivery_payload(request: WorkerRequest, uid: str, stage: str, **claims) -> bytes:
    """Canonical bytes for the independent controller to sign after inspection."""
    return _DELIVERY_DOMAIN + _canonical({
        "binding_sha256": _binding_digest(request), "uid": uid, "stage": stage, **claims,
    })


def _bounded_file(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise IsolationBrokerError("Invalid worker delivery size or file")
        value = stream.read(limit + 1)
    if len(value) != info.st_size:
        raise IsolationBrokerError("Worker delivery changed during read")
    return value


@dataclass(frozen=True)
class AcquiredWorkspace:
    commit: str
    archive: Path
    archive_sha256: str
    coverage: str


class IsolatedScanExecution:
    """Coordinate the exact broker binding and verify independent result, cleanup and provenance."""

    def __init__(self, settings: Settings, provider: WorkerExecutionProvider, *,
                 scan_id: str, tenant_id: str, repository: str,
                 work_kind: Literal["SCAN", "CHANGE_ANALYSIS"] = "SCAN"):
        location = settings.WORKER_EXECUTION_EXCHANGE
        key = settings.WORKER_EXECUTION_AUTHORITY_KEY
        require_digest(key)
        if os.name != "posix" or not Path(location).is_absolute() or not location:
            raise IsolationBrokerError("Worker execution exchange unavailable")
        self._root = Path(location)
        self._key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
        self._broker = provider
        self.scanner_provenance: dict[str, dict] = {}
        self._lease_scope = {"work_kind": work_kind, "resource_type": work_kind, "resource_id": scan_id,
                             "tenant_id": tenant_id, "required": True}
        claim = assert_current_claim(**self._lease_scope)
        self._binding = {"tenant": tenant_id, "job": claim.attempt_id, "repository": repository}
        self._deadline = monotonic() + settings.MAX_SCAN_DURATION_SECONDS - 5
        self._enabled = tuple(tool for enabled, tool in (
            (settings.SEMGREP_ENABLED, "semgrep"), (settings.TRIVY_ENABLED, "trivy"),
            (settings.OSV_SCANNER_ENABLED, "osv"),
        ) if enabled)
        if work_kind == "SCAN" and not self._enabled:
            raise IsolationBrokerError("An isolated scan requires an enabled scanner profile")

    def _wait(self, path, limit):
        while monotonic() < self._deadline:
            assert_current_claim(**self._lease_scope)
            try:
                return _bounded_file(path, limit)
            except FileNotFoundError:
                sleep(0.25)
        raise IsolationBrokerError("Worker execution deadline exhausted")

    def _deliver(self, request, uid, phase):
        inbound = self._root / "delivery" / request.run_id
        try:
            frame = json.loads(self._wait(inbound / (phase + ".json"), _ENVELOPE_BYTES),
                               object_pairs_hook=_unique_object)
            if frame.keys() != {"payload", "signature"}:
                raise ValueError
            payload = bytes.fromhex(frame["payload"])
            self._key.verify(bytes.fromhex(frame["signature"]), payload)
            if not payload.startswith(_DELIVERY_DOMAIN):
                raise ValueError
            claims = json.loads(payload[len(_DELIVERY_DOMAIN):], object_pairs_hook=_unique_object)
            if (claims.pop("binding_sha256") != _binding_digest(request) or claims.pop("uid") != uid
                    or claims.pop("stage") != phase):
                raise ValueError
            return claims
        except (InvalidSignature, ValueError, KeyError, AttributeError, TypeError, RecursionError):
            raise IsolationBrokerError("Worker delivery failed independent verification") from None

    def _run(self, request, result_limit):
        outbound = self._root / "requests"
        inbound = self._root / "delivery" / request.run_id
        assert_current_claim(**self._lease_scope)
        with NamedTemporaryFile(dir=outbound, prefix=".pending-", delete=False) as pending:
            path = Path(pending.name)
            try:
                pending.write(_canonical(request.model_dump()))
                pending.flush()
                os.link(path, outbound / (request.run_id + ".json"))
            finally:
                path.unlink(missing_ok=True)

        try:
            frame = json.loads(self._wait(inbound / "admission.json", _ENVELOPE_BYTES), object_pairs_hook=_unique_object)
            if frame.keys() != {"payload", "signature"}:
                raise ValueError
            payload, signature = bytes.fromhex(frame["payload"]), bytes.fromhex(frame["signature"])
        except (ValueError, AttributeError, TypeError, RecursionError):
            raise IsolationBrokerError("Worker admission delivery is invalid") from None
        assert_current_claim(**self._lease_scope)
        try:
            job = self._broker.submit(request, payload, signature)
        except IsolationBrokerError:
            job = self._broker.recover(request)
        try:
            result = self._deliver(request, job.uid, "result")
            state = self._broker.status(request, job.uid)["state"]
            if result == {"failed": True} and state == "FAILED":
                raise IsolationBrokerError("Isolated worker failed")
            if state != "COMPLETED" or "failed" in result:
                raise IsolationBrokerError("Worker did not complete")
            require_digest(result.get("sha256"))
            raw = self._wait(inbound / "artifact", result_limit)
            if sha256(raw).hexdigest() != result["sha256"]:
                raise IsolationBrokerError("Worker artifact digest mismatch")
        finally:
            self._broker.cancel(request, job.uid)
            if self._deliver(request, job.uid, "cleanup") != {"verified": True}:
                raise IsolationBrokerError("Worker cleanup was not independently verified")
        assert_current_claim(**self._lease_scope)
        return raw, result, job

    def acquire(self, destination: Path, archive: Path, *, commit: str | None, branch: str | None) -> AcquiredWorkspace:
        request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), commit=commit,
                                branch=branch, default_head=commit is None and branch is None,
                                retain_snapshot=self._lease_scope["work_kind"] == "SCAN", **self._binding)
        raw, result, _ = self._run(request, MAX_BUNDLE_BYTES)
        if result.keys() != {"commit", "sha256"} or (commit is not None and result["commit"] != commit):
            raise IsolationBrokerError("Worker returned a different commit")
        expected = identity(**self._binding, commit=result["commit"])
        archive.write_bytes(raw)
        manifest = materialize_snapshot(archive, result["sha256"], expected, destination, restore_git=True)
        return AcquiredWorkspace(result["commit"], archive, result["sha256"], manifest["coverage"])

    def scan(self, workspace: AcquiredWorkspace) -> dict[str, ScannerResult]:
        results = {}
        for scanner in self._enabled:
            request = WorkerRequest(profile="scanner", run_id=str(uuid4()), commit=workspace.commit, scanner=scanner,
                                    digest=workspace.archive_sha256, **self._binding)
            raw, result, job = self._run(request, MAX_SCANNER_RESULT_BYTES)
            if result.keys() != {"sha256", "scanner_artifacts"}:
                raise IsolationBrokerError("Invalid signed scanner result metadata")
            verified = verify_scanner_result(raw, request=request, result_sha256=result["sha256"],
                                             scanner_artifacts=result["scanner_artifacts"],
                                             source_coverage=workspace.coverage)
            results[verified.tool] = verified
            self.scanner_provenance[verified.tool] = {
                "run_id": job.run_id,
                "job_uid": job.uid,
                "source_sha256": request.digest,
                "result_sha256": result["sha256"],
                "scanner_artifacts": result["scanner_artifacts"],
                "cleanup_verified": True,
            }
        return results
