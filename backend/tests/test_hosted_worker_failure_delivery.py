"""Representative failure at the qualification controller's scanner handoff."""

import json
from pathlib import Path
from runpy import run_path
import sys
from types import ModuleType
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.execution.isolated_scan import delivery_payload
from app.execution.worker_contracts import WorkerRequest


@pytest.mark.parametrize("scanner_exit", [1, 137])
def test_failed_scanner_delivers_failure_and_releases_retained_source(tmp_path, monkeypatch, scanner_exit):
    private = Path(__file__).resolve().parents[2] / "deploy" / "k3s" / "private"
    monkeypatch.syspath_prepend(str(private))
    # The isolated controller phase never uses the SQL driver.
    monkeypatch.setitem(sys.modules, "psycopg", ModuleType("psycopg"))
    env = run_path(str(private / "verify-api-worker-scan.py"))
    request = WorkerRequest(profile="scanner", scanner="semgrep", run_id=str(uuid4()),
                            repository=env["URL"], job=str(uuid4()), tenant=str(uuid4()),
                            commit="a" * 40, digest="b" * 64)
    profile = ("scanner", "semgrep")
    key = Ed25519PrivateKey.generate()
    uid = str(uuid4())
    cfg = "sha256:" + "c" * 64
    pinned = "registry.invalid/repolens/worker@sha256:" + "d" * 64
    opts = {"image": pinned, "binary_sha256": "e" * 64, "config_sha256": "f" * 64}
    control = "1" * 64
    controls = {"memory_limit": 1024**3, "host_pid_limit": 256, "cpu_quota": 1000, "cpu_period": 1000,
                "network_policy_sha256": control}
    source = "rl-snapshot-" + UUID(request.job).hex
    controller = env["Provisioner"].__new__(env["Provisioner"])
    controller.directory, controller.key = tmp_path, key
    controller.options = {profile: {"options": opts, "controls": control, "config_image_id": cfg}}
    controller.active = {source: tmp_path / source}
    (tmp_path / "exchange" / "delivery").mkdir(parents=True)
    inbound = tmp_path / "exchange" / "delivery" / request.run_id
    state = {"job": True, "pods": True}

    def volume(name, size_mib, inodes):
        controller.active[name] = tmp_path / name
        return controller.active[name]

    def kubectl(*args):
        if "pods" in args:
            return json.dumps({"items": [{
                "metadata": {"ownerReferences": [{"uid": uid}]},
                "spec": {"runtimeClassName": "repolens-sandbox", "containers": [{"image": pinned}]},
                "status": {"containerStatuses": [{"imageID": cfg, "state": {"terminated": {"exitCode": scanner_exit}}}]},
            }] if state["pods"] else []})
        if args[-1] == "name":
            frame = json.loads((inbound / "result.json").read_bytes())
            payload = delivery_payload(request, uid, "result", failed=True, host_controls=controls)
            assert bytes.fromhex(frame["payload"]) == payload
            key.public_key().verify(bytes.fromhex(frame["signature"]), payload)
            state.update(job=False, pods=False)
            return ""
        return json.dumps({"metadata": {"uid": uid}, "status": {
            "conditions": [{"type": "Failed", "status": "True"}],
        }})

    controller.volume = volume
    controller.kubectl = kubectl
    controller.grant_execution = lambda *args, **kwargs: controls
    controller.release = controller.active.pop

    with pytest.raises(AssertionError, match="Private worker failed"):
        controller.phase(request, last=False)

    assert not state["job"] and not state["pods"] and not controller.active
    assert not (inbound / "artifact").exists()
    frame = json.loads((inbound / "cleanup.json").read_bytes())
    payload = delivery_payload(request, uid, "cleanup", verified=True)
    assert bytes.fromhex(frame["payload"]) == payload
    key.public_key().verify(bytes.fromhex(frame["signature"]), payload)
