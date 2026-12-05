"""Broker lifecycle calls must be bound to the admitted request and Job UID."""

import json
from time import time
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.execution.kubernetes_isolation import IsolationBrokerError, KubernetesProbeBroker
from app.execution.worker_admission import WorkerAdmission, WorkerRequest, receipt_payload


def test_lifecycle_requires_exact_request_and_job_uid_after_restart(tmp_path):
    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository="https://github.com/example/repository.git", commit="a" * 40)
    options = {"image": "registry.example/worker@sha256:" + "b" * 64, "proxy_ip": "10.43.0.20"}
    controls = "c" * 64
    now = int(time())
    payload = receipt_payload(request, options, controls, now, now + 30)
    uid = str(uuid4())
    calls = []
    metadata = {}

    def handle(http_request):
        calls.append(http_request.method)
        if http_request.method == "POST":
            metadata.update(json.loads(http_request.content)["metadata"], uid=uid)
        if http_request.method == "DELETE":
            assert json.loads(http_request.content)["preconditions"] == {"uid": uid}
            assert json.loads(http_request.content)["propagationPolicy"] == "Foreground"
            return httpx.Response(200, json={"status": "Success"})
        return httpx.Response(200, json={"metadata": metadata, "status": {
            "conditions": [{"type": "Complete", "status": "True"}],
        }})

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        scheduler = KubernetesProbeBroker(client, lambda: "test-only")
        db = tmp_path / "admissions.db"
        admission = WorkerAdmission(scheduler, key.public_key(), db, controls, **options)
        result = admission.submit(request, payload, key.sign(payload))
        assert result.uid == uid
        reopened = WorkerAdmission(scheduler, key.public_key(), db, controls, **options)
        # The caller lost the response and only retained its original binding.
        with pytest.raises(IsolationBrokerError):
            reopened.recover(request.model_copy(update={"tenant": str(uuid4())}))
        with pytest.raises(IsolationBrokerError):
            reopened.recover(request.model_copy(update={"run_id": str(uuid4())}))
        assert reopened.recover(request) == result
        with pytest.raises(IsolationBrokerError):
            reopened.status(request.model_copy(update={"tenant": str(uuid4())}), uid)
        with pytest.raises(IsolationBrokerError):
            reopened.cancel(request, str(uuid4()))
        assert reopened.status(request, uid) == {"state": "COMPLETED", "production_certification": False}
        assert reopened.cancel(request, uid) == {"deletion_requested": True, "cleanup_verified": False}
    assert calls == ["POST", "GET", "DELETE"]


def test_ambiguous_kubernetes_submit_cannot_be_reissued_or_recovered(tmp_path):
    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository="https://github.com/example/repository.git", commit="a" * 40)
    options = {"image": "registry.example/worker@sha256:" + "b" * 64, "proxy_ip": "10.43.0.20"}
    controls = "c" * 64
    now = int(time())
    payload = receipt_payload(request, options, controls, now, now + 30)
    calls = []

    def handle(http_request):
        calls.append(http_request.method)
        raise httpx.ReadTimeout("response unavailable", request=http_request)

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        scheduler = KubernetesProbeBroker(client, lambda: "test-only")
        db = tmp_path / "admissions.db"
        admission = WorkerAdmission(scheduler, key.public_key(), db, controls, **options)
        signature = key.sign(payload)
        with pytest.raises(IsolationBrokerError):
            admission.submit(request, payload, signature)
        reopened = WorkerAdmission(scheduler, key.public_key(), db, controls, **options)
        with pytest.raises(IsolationBrokerError):
            reopened.recover(request)
        with pytest.raises(IsolationBrokerError):
            reopened.submit(request, payload, signature)
    assert calls == ["POST"]


def test_job_is_deleted_if_its_uid_cannot_be_persisted(tmp_path):
    import sqlite3

    key = Ed25519PrivateKey.generate()
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository="https://github.com/example/repository.git", commit="a" * 40)
    options = {"image": "registry.example/worker@sha256:" + "b" * 64, "proxy_ip": "10.43.0.20"}
    controls = "c" * 64
    now = int(time())
    payload = receipt_payload(request, options, controls, now, now + 30)
    uid = str(uuid4())
    replay = tmp_path / "admissions.db"
    calls = []

    def handle(http_request):
        calls.append(http_request.method)
        if http_request.method == "POST":
            with sqlite3.connect(replay) as db:
                db.execute("CREATE TRIGGER fail_handle BEFORE INSERT ON worker_job_handles "
                           "BEGIN SELECT RAISE(ABORT, 'disposable write failure'); END")
            metadata = json.loads(http_request.content)["metadata"]
            return httpx.Response(201, json={"metadata": dict(metadata, uid=uid)})
        assert http_request.method == "DELETE"
        request_body = json.loads(http_request.content)
        assert request_body["preconditions"] == {"uid": uid}
        assert request_body["propagationPolicy"] == "Foreground"
        return httpx.Response(200, json={"status": "Success"})

    with httpx.Client(base_url="https://kubernetes.default.svc", transport=httpx.MockTransport(handle)) as client:
        scheduler = KubernetesProbeBroker(client, lambda: "test-only")
        admission = WorkerAdmission(scheduler, key.public_key(), replay, controls, **options)
        with pytest.raises(IsolationBrokerError, match="handle could not be recorded"):
            admission.submit(request, payload, key.sign(payload))
        with pytest.raises(IsolationBrokerError):
            admission.recover(request)
        with pytest.raises(IsolationBrokerError):
            admission.submit(request, payload, key.sign(payload))
    assert calls == ["POST", "DELETE"]
