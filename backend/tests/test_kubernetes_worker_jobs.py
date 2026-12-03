from uuid import uuid4
import json

import pytest

from app.execution.kubernetes_worker_jobs import worker_job

IMAGE = "registry.example/repolens/worker@sha256:" + "a" * 64


def request(profile):
    return {"profile": profile, "run_id": str(uuid4()), "tenant": str(uuid4()),
            "job": str(uuid4()), "image": IMAGE,
            "repository": "https://github.com/example/repo.git"}


def test_actual_acquisition_job_has_fixed_proxy_and_private_claims():
    args = request("acquisition")
    manifest = worker_job(**args, proxy_ip="10.96.0.20")
    pod = manifest["spec"]["template"]["spec"]
    worker = pod["containers"][0]
    assert pod["automountServiceAccountToken"] is False
    assert pod["runtimeClassName"] == "repolens-sandbox"
    assert worker["command"][4:6] == ["app.execution.staging_workers", "acquire"]
    assert worker["command"][-2:] == ["--output", "/snapshot/source.zip"]
    assert {v["name"] for v in pod["volumes"]} == {"scratch", "snapshot"}
    assert all("persistentVolumeClaim" in v for v in pod["volumes"])
    assert pod["volumes"][1]["persistentVolumeClaim"]["readOnly"] is False
    assert {"name": "REPOLENS_STAGING_GIT_PROXY", "value": "10.96.0.20"} in worker["env"]


def test_scanner_job_separates_writable_preparation_from_read_only_source():
    args = request("scanner")
    artifact_digests = {"binary_sha256": "c" * 64, "config_sha256": "d" * 64}
    manifest = worker_job(**args, commit="a" * 40, digest="b" * 64, scanner="semgrep", **artifact_digests)
    pod = manifest["spec"]["template"]["spec"]
    worker = pod["containers"][0]
    prepare, = pod["initContainers"]
    assert prepare["command"][4:6] == ["app.execution.staging_workers", "prepare-scan"]
    assert worker["command"][4:6] == ["app.execution.staging_workers", "scan"]
    for command in (prepare["command"], worker["command"]):
        assert command[command.index("--run-id") + 1] == args["run_id"]
    assert "--bundle" not in worker["command"]
    assert worker["command"][-6:-2] == ["--binary-sha256", "c" * 64, "--config-sha256", "d" * 64]
    assert prepare["volumeMounts"] == [
        {"name": "snapshot", "mountPath": "/snapshot", "readOnly": True},
        {"name": "input", "mountPath": "/scan-input"},
    ]
    assert worker["volumeMounts"] == [
        {"name": "scratch", "mountPath": "/scratch"},
        {"name": "input", "mountPath": "/scan-input", "readOnly": True},
        {"name": "result", "mountPath": "/result"},
    ]
    volumes = {volume["name"]: volume["persistentVolumeClaim"] for volume in pod["volumes"]}
    assert volumes["snapshot"]["readOnly"] is True
    assert volumes["input"]["claimName"].startswith("rl-input-")
    assert volumes["result"]["claimName"].startswith("rl-result-")
    assert "PROXY" not in json.dumps([prepare["env"], worker["env"]])
    assert prepare["securityContext"] == worker["securityContext"]
    assert "hostPath" not in json.dumps(pod)
    with pytest.raises(ValueError):
        worker_job(**args, commit="a"*40, digest="b"*64, scanner="semgrep", proxy_ip="10.96.0.20", **artifact_digests)


@pytest.mark.parametrize("proxy", ["127.0.0.1", "169.254.169.254", "8.8.8.8", "10.0.0.1:3128"])
def test_reject_invalid_proxy(proxy):
    with pytest.raises(ValueError):
        worker_job(**request("acquisition"), proxy_ip=proxy)


def test_scan_requires_exact_revision_and_digest():
    with pytest.raises(ValueError):
        worker_job(**request("scanner"), scanner="trivy")
    with pytest.raises(ValueError):
        worker_job(**request("scanner"), scanner="trivy", commit="a" * 40, digest="b" * 64)


@pytest.mark.parametrize("tool", ["trivy", "osv"])
def test_vulnerability_scanner_requires_database_digest_in_worker_command(tool):
    args = {**request("scanner"), "scanner": tool, "commit": "a" * 40, "digest": "b" * 64,
            "binary_sha256": "c" * 64, "config_sha256": "d" * 64}
    with pytest.raises(ValueError):
        worker_job(**args)
    worker = worker_job(**args, database_sha256="e" * 64)["spec"]["template"]["spec"]["containers"][0]
    index = worker["command"].index("--database-sha256")
    assert worker["command"][index + 1] == "e" * 64
