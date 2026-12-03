"""Local, peer-authenticated transport for the worker admission broker.

The host owns the Unix socket directory, allowed UIDs and provisioning map.
One bounded packet carries a signed admission request. Unsupported platforms
and missing credentials have no alternate network transport.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import json
from pathlib import Path
import socket
from struct import Struct
from typing import Literal

from app.execution.kubernetes_isolation import IsolationBrokerError, ProbeIdentity
from app.execution.worker_admission import WorkerAdmission, WorkerRequest

_PEER_CREDENTIALS = Struct("iII")
_MAX_REQUEST = 8192
_MAX_RESPONSE = 1024
_REJECTED = {"error": "Worker admission unavailable"}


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
        binding = WorkerRequest.model_validate(frame["request"])
        admission = admissions[binding.profile, binding.scanner]
        if frame.keys() == {"request", "payload", "signature"}:
            result = asdict(admission.submit(binding, bytes.fromhex(frame["payload"]), bytes.fromhex(frame["signature"])))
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


def _exchange(path: Path, broker_uid: int, request: dict) -> dict:
    frame = json.dumps(request, separators=(",", ":")).encode()
    try:
        if len(frame) > _MAX_REQUEST:
            raise ValueError("Worker admission request too large")
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(20)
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


def request_admission(path: Path, broker_uid: int, binding: WorkerRequest, payload: bytes,
                      signature: bytes) -> ProbeIdentity:
    response = _exchange(path, broker_uid, {"request": binding.model_dump(), "payload": payload.hex(),
                                           "signature": signature.hex()})
    try:
        admitted = ProbeIdentity(**response)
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
