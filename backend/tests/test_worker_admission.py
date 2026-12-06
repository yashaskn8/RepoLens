"""Exercise signed admission against the existing Job scheduler without a cluster."""

import json
import os
import socket
from threading import Thread
from time import time
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from app.execution.kubernetes_isolation import IsolationBrokerError, KubernetesProbeBroker

IMAGE = "registry.example/repolens/worker@sha256:" + "1" * 64
CONTROLS = "2" * 64
REPOSITORY = "https://github.com/example/repository.git"


def test_signed_admission_uses_existing_job_identity_and_fences_replay_after_restart(tmp_path):
    from app.execution.worker_admission import WorkerAdmission, WorkerRequest, receipt_payload

    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository=REPOSITORY, commit="a" * 40)
    registry = tmp_path / "admissions.db"
    now = int(time())
    payload = receipt_payload(request, {"image": IMAGE, "proxy_ip": "10.43.0.5"}, CONTROLS, now, now + 30)
    signature = key.sign(payload)
    calls = []
    job_uid = str(uuid4())

    def handle(http_request):
        calls.append(json.loads(http_request.content))
        return httpx.Response(201, json={"metadata": {**calls[-1]["metadata"], "uid": job_uid}})

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        scheduler = KubernetesProbeBroker(client, lambda: "test-only")
        admission = WorkerAdmission(scheduler, key.public_key(), registry, CONTROLS,
                                    image=IMAGE, proxy_ip="10.43.0.5")
        result = admission.submit(request, payload, signature)
        assert result.uid == job_uid and result.run_id == request.run_id
        assert request.commit in calls[0]["spec"]["template"]["spec"]["containers"][0]["command"]
        restarted = WorkerAdmission(scheduler, key.public_key(), registry, CONTROLS,
                                    image=IMAGE, proxy_ip="10.43.0.5")
        with pytest.raises(IsolationBrokerError):
            restarted.submit(request, payload, signature)
        assert len(calls) == 1


def test_ambiguous_submission_is_consumed_without_a_second_control_plane_call(tmp_path):
    from app.execution.worker_admission import WorkerAdmission, WorkerRequest, receipt_payload

    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository=REPOSITORY, commit="a" * 40)
    options = {"image": IMAGE, "proxy_ip": "10.43.0.5"}
    now = int(time())
    payload = receipt_payload(request, options, CONTROLS, now, now + 45)
    signature = key.sign(payload)
    calls = []

    def handle(http_request):
        calls.append(http_request.method)
        raise httpx.ReadTimeout("synthetic ambiguous response")

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        admission = WorkerAdmission(KubernetesProbeBroker(client, lambda: "test-only"), key.public_key(),
                                    tmp_path / "admissions.db", CONTROLS, **options)
        with pytest.raises(IsolationBrokerError, match="Kubernetes probe request failed"):
            admission.submit(request, payload, signature)
        with pytest.raises(IsolationBrokerError, match="Worker admission evidence unavailable"):
            admission.submit(request, payload, signature)
    assert calls == ["POST"]


@pytest.mark.parametrize("condition", ["missing", "wrong_signer", "expired", "future", "long_lived", "tenant",
                                      "job", "commit", "repository", "run_id", "image", "policy", "proxy", "db"])
def test_no_control_plane_call_without_current_exact_evidence(tmp_path, condition):
    from app.execution.worker_admission import WorkerAdmission, WorkerRequest, receipt_payload

    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="scanner" if condition == "db" else "acquisition", run_id=str(uuid4()),
                            tenant=str(uuid4()), job=str(uuid4()), repository=REPOSITORY, commit="a" * 40,
                            **({"scanner": "trivy", "digest": "b" * 64} if condition == "db" else {}))
    options = {"image": IMAGE, "proxy_ip": "10.43.0.5"} if request.profile == "acquisition" else {
        "image": IMAGE, "binary_sha256": "3" * 64, "config_sha256": "4" * 64, "database_sha256": "5" * 64,
    }
    expected = options.copy()
    now = int(time())
    controls = "6" * 64 if condition == "policy" else CONTROLS
    times = {"expired": (now - 60, now - 1), "future": (now + 3, now + 10), "long_lived": (now, now + 120)}
    if condition == "image":
        options["image"] = IMAGE[:-1] + "9"
    if condition == "proxy":
        options["proxy_ip"] = "10.43.0.6"
    if condition == "db":
        options["database_sha256"] = "9" * 64
    payload = receipt_payload(request, options, controls, *times.get(condition, (now, now + 30)))
    signature = (Ed25519PrivateKey.generate() if condition == "wrong_signer" else key).sign(payload)
    if condition in {"tenant", "job", "run_id", "commit", "repository"}:
        request = request.model_copy(update={condition: {"commit": "b" * 40,
                                                         "repository": "https://github.com/example/other.git"}.get(
                                                             condition, str(uuid4()))})

    def handle(_):
        pytest.fail("unverified admission reached Kubernetes")

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        admission = WorkerAdmission(KubernetesProbeBroker(client, lambda: "test-only"), key.public_key(),
                                    tmp_path / "admissions.db", CONTROLS, **expected)
        with pytest.raises(IsolationBrokerError):
            admission.submit(request, payload, b"" if condition == "missing" else signature)


@pytest.mark.parametrize("extra", [{"command": ["unexpected"]}, {"image": IMAGE}, {"budget": 0},
                                   {"commit": None}, {"repository": "https://example.invalid/x/y.git"}])
def test_request_rejects_unknown_fields_and_requires_canonical_immutable_identity(extra):
    from app.execution.worker_admission import WorkerRequest

    valid = {"profile": "acquisition", "run_id": str(uuid4()), "tenant": str(uuid4()), "job": str(uuid4()),
             "repository": REPOSITORY, "commit": "a" * 40}
    with pytest.raises(ValidationError):
        WorkerRequest.model_validate({**valid, **extra})


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux kernel peer credentials required")
@pytest.mark.parametrize("authorized, oversized", [(False, False), (True, True), (True, False)])
def test_broker_checks_kernel_peer_and_bounds_message_before_admission(authorized, oversized):
    from app.execution.worker_admission import WorkerRequest
    from app.execution.worker_admission_socket import serve_connection
    from app.execution.kubernetes_isolation import ProbeIdentity

    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository=REPOSITORY, commit="a" * 40)
    uid = str(uuid4())
    calls = []

    class Admission:
        def submit(self, binding, payload, signature):
            calls.append((binding, payload, signature))
            return ProbeIdentity(binding.profile, binding.run_id, uid)

    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    caller = os.getuid() if authorized else os.getuid() + 1
    with client, server:
        client.settimeout(3)
        worker = Thread(target=serve_connection, args=(server, caller, {("acquisition", None): Admission()}))
        if authorized:
            frame = json.dumps({"request": request.model_dump(), "payload": b"receipt".hex(),
                                "signature": (b"s" * 64).hex()}).encode()
            client.sendall(b"x" * 16384 if oversized else frame)
        worker.start()
        result = json.loads(client.recv(4096))
        worker.join(3)
    assert not worker.is_alive()
    if authorized and not oversized:
        assert result == {"profile": "acquisition", "run_id": request.run_id, "uid": uid}
        assert calls == [(request, b"receipt", b"s" * 64)]
    else:
        assert result == {"error": "Worker admission unavailable"}
        assert not calls
