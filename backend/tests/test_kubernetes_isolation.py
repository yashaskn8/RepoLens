"""Zero-network tests for the staging-only Kubernetes job contract."""
import json
from uuid import uuid4

import httpx
import pytest

from app.execution.kubernetes_isolation import (
    API_PATH, NAMESPACE, IsolationBrokerError, KubernetesProbeBroker,
    ProbeIdentity, job_name, probe_job,
)

IMAGE = "registry.example/repolens/probe@sha256:" + "a" * 64


@pytest.mark.parametrize("profile", ["acquisition", "scanner"])
def test_probe_is_restricted(profile):
    run = str(uuid4())
    manifest = probe_job(profile, run, IMAGE)
    assert manifest["metadata"]["name"] == job_name(profile, run)
    spec = manifest["spec"]
    pod = spec["template"]["spec"]
    worker = pod["containers"][0]
    assert spec["backoffLimit"] == 0 and spec["activeDeadlineSeconds"] == 90
    assert spec["parallelism"] == spec["completions"] == 1
    assert pod["automountServiceAccountToken"] is False
    assert pod["enableServiceLinks"] is False
    assert pod["runtimeClassName"] == "repolens-sandbox"
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert worker["securityContext"]["readOnlyRootFilesystem"] is True
    assert worker["securityContext"]["allowPrivilegeEscalation"] is False
    assert worker["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert "envFrom" not in worker and "hostPath" not in json.dumps(pod)
    assert worker["image"] == IMAGE
    assert pod["volumes"][0]["emptyDir"] == {"medium": "Memory", "sizeLimit": "64Mi"}
    assert "resources" in worker
    assert worker["command"][:4] == ["python3", "-I", "-B", "-c"]


@pytest.mark.parametrize("image", ["python:latest", "python", "x@sha256:bad", "x;sh"])
def test_image_must_be_immutable(image):
    with pytest.raises(ValueError):
        probe_job("scanner", str(uuid4()), image)


def test_reject_invalid_request_fields():
    with pytest.raises(ValueError):
        probe_job("arbitrary", str(uuid4()), IMAGE)
    with pytest.raises(ValueError):
        probe_job("scanner", "../other", IMAGE)


def test_lifecycle_uid_fenced_and_no_retry():
    run, uid = str(uuid4()), str(uuid4())
    calls = []
    def handler(request):
        calls.append(request.method)
        assert request.headers["Authorization"] == "Bearer test-only"
        if request.method == "POST":
            assert request.url.path == API_PATH
            assert json.loads(request.content) == probe_job("scanner", run, IMAGE)
        else:
            assert request.url.path == f"{API_PATH}/{job_name('scanner', run)}"
        if request.method == "DELETE":
            body = json.loads(request.content)
            assert body["preconditions"] == {"uid": uid}
            assert body["propagationPolicy"] == "Foreground"
            return httpx.Response(200, json={"status": "Success"})
        return httpx.Response(200, json={
            "metadata": {"name": job_name("scanner", run), "namespace": NAMESPACE,
                         "uid": uid, "labels": {"repolens.io/run": run,
                                               "repolens.io/profile": "scanner"}},
            "status": {"conditions": [{"type": "Complete", "status": "True"}]},
        })
    with httpx.Client(base_url="https://kubernetes.default.svc",
                      transport=httpx.MockTransport(handler)) as client:
        broker = KubernetesProbeBroker(client, lambda: "test-only")
        identity = broker.submit("scanner", run, IMAGE)
        assert identity == ProbeIdentity("scanner", run, uid)
        assert broker.status(identity) == {"state": "COMPLETED", "production_certification": False}
        broker.cancel(identity)
    assert calls == ["POST", "GET", "DELETE"]


def test_conflict_is_not_retried_or_leaked():
    calls = []
    def handler(request):
        calls.append(request.method)
        return httpx.Response(409, json={"message": "sensitive control-plane diagnostic"})
    with httpx.Client(base_url="https://kubernetes.default.svc",
                      transport=httpx.MockTransport(handler)) as client:
        broker = KubernetesProbeBroker(client, lambda: "test-only")
        with pytest.raises(IsolationBrokerError) as error:
            broker.submit("scanner", str(uuid4()), IMAGE)
    assert calls == ["POST"]
    assert "sensitive" not in str(error.value)


def test_status_rejects_wrong_uid():
    run = str(uuid4())
    def handler(request):
        return httpx.Response(200, json={"metadata": {
            "name": job_name("scanner", run), "namespace": NAMESPACE,
            "uid": str(uuid4()), "labels": {"repolens.io/run": run,
                                           "repolens.io/profile": "scanner"}}})
    with httpx.Client(base_url="https://kubernetes.default.svc",
                      transport=httpx.MockTransport(handler)) as client:
        broker = KubernetesProbeBroker(client, lambda: "test-only")
        with pytest.raises(IsolationBrokerError, match="UID changed"):
            broker.status(ProbeIdentity("scanner", run, str(uuid4())))
