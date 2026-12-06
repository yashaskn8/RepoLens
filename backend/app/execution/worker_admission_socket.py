"""Local, peer-authenticated transport for the worker admission broker.

The host owns the Unix socket directory, allowed UIDs and provisioning map.
One bounded packet carries a signed admission request. Unsupported platforms
and missing credentials have no alternate network transport.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import json
from pathlib import Path, PurePosixPath
import socket
from struct import Struct
from typing import Any, Literal, TYPE_CHECKING

from app.execution.worker_contracts import IsolationBrokerError, WorkerIdentity, WorkerRequest

if TYPE_CHECKING:
    from app.execution.worker_admission import WorkerAdmission

_PEER_CREDENTIALS = Struct("iII")
_MAX_REQUEST = 8192
_MAX_RESPONSE = 1024
_REJECTED = {"error": "Worker admission unavailable"}
_ALLOWED_PROFILES = frozenset({"acquisition", "scanner"})
_ALLOWED_SCANNERS = frozenset({"semgrep", "trivy", "osv"})


def _authenticate(connection: socket.socket, expected_uid: int) -> None:
    pid, uid, _ = _PEER_CREDENTIALS.unpack(connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size,
    ))
    if pid <= 0 or uid != expected_uid:
        raise IsolationBrokerError("Worker broker peer rejected")


def serve_connection(connection: socket.socket, caller_uid: int,
                     admissions: Mapping[tuple[str, str | None], WorkerAdmission]) -> None:
    """Serve one accepted SOCK_SEQPACKET connection and expire idle clients."""
    connection.settimeout(2)
    try:
        _authenticate(connection, caller_uid)
        packet = connection.recv(_MAX_REQUEST + 1)
        if len(packet) > _MAX_REQUEST:
            raise ValueError("Worker admission request too large")
        frame = json.loads(packet)
        if not isinstance(frame, dict):
            raise ValueError("Invalid worker admission request")
        if frame.keys() == {"action"} and frame["action"] in ("capabilities", "enforced-capabilities"):
            profiles = admissions.keys()
            if frame["action"] == "enforced-capabilities":
                profiles = [key for key, admission in admissions.items() if admission.requires_live_controls]
            result = {
                "profiles": [
                    [profile, scanner]
                    for profile, scanner in sorted(
                        profiles,
                        key=lambda pair: (pair[0], pair[1] or ""),
                    )
                ]
            }
        else:
            binding = WorkerRequest.model_validate(frame["request"])
            admission = admissions[binding.profile, binding.scanner]
            if frame.keys() == {"request", "payload", "signature"}:
                result = asdict(admission.submit(binding, bytes.fromhex(frame["payload"]), bytes.fromhex(frame["signature"])))
            elif frame.keys() == {"request", "action"} and frame["action"] == "recover":
                result = asdict(admission.recover(binding))
            elif frame.keys() == {"request", "action", "uid"} and frame["action"] == "status":
                result = admission.status(binding, frame["uid"])
            elif frame.keys() == {"request", "action", "uid"} and frame["action"] == "cancel":
                result = admission.cancel(binding, frame["uid"])
            else:
                raise ValueError("Invalid worker admission action")
    except (AttributeError, IsolationBrokerError, KeyError, OSError, TypeError, ValueError):
        result = _REJECTED
    try:
        connection.sendall(json.dumps(result, separators=(",", ":")).encode())
    except OSError:
        # The broker may already have consumed the receipt. Never retry a send.
        pass


def _exchange(path: Path, broker_uid: int, request: dict, *, timeout: float = 20.0) -> dict:
    frame = json.dumps(request, separators=(",", ":")).encode()
    try:
        if len(frame) > _MAX_REQUEST:
            raise ValueError("Worker admission request too large")
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(timeout)
            connection.connect(str(path))
            _authenticate(connection, broker_uid)
            connection.sendall(frame)
            result = connection.recv(_MAX_RESPONSE + 1)
        if len(result) > _MAX_RESPONSE:
            raise ValueError("Worker admission response too large")
        response = json.loads(result)
        if not isinstance(response, dict) or "error" in response:
            raise ValueError("Worker admission was rejected")
        return response
    except (AttributeError, IsolationBrokerError, OSError, TypeError, ValueError):
        raise IsolationBrokerError("Worker admission unavailable") from None


def probe_admission_capabilities(path: Path, broker_uid: int, *,
                                 require_live_controls: bool = False) -> frozenset[tuple[str, str | None]]:
    """Read configured profiles from a live peer, without certifying execution."""
    if not hasattr(socket, "SO_PEERCRED"):
        return frozenset()
    if type(broker_uid) is not int or not 0 < broker_uid < 2**32 - 1:
        return frozenset()
    posix_path = PurePosixPath(path.as_posix())
    if not posix_path.is_absolute() or ".." in posix_path.parts or len(posix_path.parts) < 3:
        return frozenset()
    try:
        action = "enforced-capabilities" if require_live_controls else "capabilities"
        response = _exchange(path, broker_uid, {"action": action}, timeout=2.0)
    except IsolationBrokerError:
        return frozenset()
    raw_profiles = response.get("profiles")
    if response.keys() != {"profiles"} or not isinstance(raw_profiles, list):
        return frozenset()
    verified: set[tuple[str, str | None]] = set()
    for entry in raw_profiles:
        if not isinstance(entry, list) or len(entry) != 2:
            return frozenset()
        profile, scanner = entry
        if not isinstance(profile, str) or profile not in _ALLOWED_PROFILES:
            return frozenset()
        if profile == "acquisition":
            if scanner is not None:
                return frozenset()
        elif not isinstance(scanner, str) or scanner not in _ALLOWED_SCANNERS:
            return frozenset()
        verified.add((profile, scanner))
    return frozenset(verified)


def configured_admission_profiles(settings: Any) -> frozenset[tuple[str, str | None]]:
    """Inspect the peer-authenticated profile inventory for diagnostics."""
    raw_path = getattr(settings, "WORKER_ADMISSION_SOCKET_PATH", "")
    broker_uid = getattr(settings, "WORKER_ADMISSION_BROKER_UID", None)
    if not isinstance(raw_path, str) or not raw_path.strip():
        return frozenset()
    if type(broker_uid) is not int or not 0 < broker_uid < 2**32 - 1:
        return frozenset()
    return probe_admission_capabilities(Path(raw_path.strip()), broker_uid)


class WorkerBrokerClient:
    """Worker provider bound to the operator-configured host admission socket."""

    def __init__(self, settings: Any) -> None:
        raw_path = getattr(settings, "WORKER_ADMISSION_SOCKET_PATH", "")
        broker_uid = getattr(settings, "WORKER_ADMISSION_BROKER_UID", None)
        if not isinstance(raw_path, str) or not raw_path.strip() or type(broker_uid) is not int or not 0 < broker_uid < 2**32 - 1:
            raise IsolationBrokerError("Worker admission broker is not configured")
        self.socket_path = Path(raw_path.strip())
        self.broker_uid = broker_uid

    def available_profiles(self) -> frozenset[tuple[str, str | None]]:
        return probe_admission_capabilities(self.socket_path, self.broker_uid)

    def submit(self, binding: WorkerRequest, payload: bytes, signature: bytes) -> WorkerIdentity:
        return request_admission(self.socket_path, self.broker_uid, binding, payload, signature)

    def recover(self, binding: WorkerRequest) -> WorkerIdentity:
        response = _exchange(self.socket_path, self.broker_uid, {"request": binding.model_dump(), "action": "recover"})
        return _response_identity(response, binding)

    def status(self, binding: WorkerRequest, uid: str) -> dict:
        return request_worker_lifecycle(self.socket_path, self.broker_uid, binding, uid, "status")

    def cancel(self, binding: WorkerRequest, uid: str) -> dict:
        return request_worker_lifecycle(self.socket_path, self.broker_uid, binding, uid, "cancel")


ProductionWorkerBrokerClient = WorkerBrokerClient


def request_admission(path: Path, broker_uid: int, binding: WorkerRequest, payload: bytes,
                      signature: bytes) -> WorkerIdentity:
    response = _exchange(path, broker_uid, {"request": binding.model_dump(), "payload": payload.hex(),
                                           "signature": signature.hex()})
    return _response_identity(response, binding)


def _response_identity(response: dict, binding: WorkerRequest) -> WorkerIdentity:
    try:
        admitted = WorkerIdentity(**response)
        if admitted.profile != binding.profile or admitted.run_id != binding.run_id:
            raise ValueError("Worker admission response mismatch")
        return admitted
    except (TypeError, ValueError):
        raise IsolationBrokerError("Worker admission unavailable") from None


def request_worker_lifecycle(path: Path, broker_uid: int, binding: WorkerRequest, uid: str,
                             action: Literal["status", "cancel"]) -> dict:
    response = _exchange(path, broker_uid, {"request": binding.model_dump(), "action": action, "uid": uid})
    if action == "cancel" and response == {"deletion_requested": True, "cleanup_verified": False}:
        return response
    if (action == "status" and response.keys() == {"state", "production_certification"}
            and response["production_certification"] is False
            and response["state"] in ("FAILED", "COMPLETED", "PENDING_OR_RUNNING")):
        return response
    raise IsolationBrokerError("Worker lifecycle response unavailable or invalid")
