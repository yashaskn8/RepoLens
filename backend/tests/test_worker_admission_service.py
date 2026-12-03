"""Verify the executable broker's launch and transport boundaries."""

import os
import socket
from threading import Thread
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.execution.kubernetes_isolation import IsolationBrokerError, ProbeIdentity
from app.execution.worker_admission import WorkerRequest


def policy(**overrides):
    return {
        "caller_uid": 10001,
        "authority_key": "a" * 64,
        "kubernetes_origin": "https://kubernetes.default.svc",
        "credentials_directory": "/run/repolens/kubernetes",
        "socket_path": "/run/repolens/admission/socket",
        "replay_db": "/var/lib/repolens/admission/replay.sqlite3",
        "profiles": [{"profile": "acquisition", "controls_sha256": "b" * 64, "proxy_ip": "10.43.0.5",
                      "image": "registry.example/repolens/acquisition@sha256:" + "c" * 64}],
        **overrides,
    }


@pytest.mark.parametrize("changes", [
    {"caller_uid": 0}, {"socket_path": "relative/admission"}, {"command": "unexpected"},
    {"kubernetes_origin": "http://kubernetes.default.svc"},
    {"kubernetes_origin": "https://arbitrary@kubernetes.default.svc/"},
    {"kubernetes_origin": "https://kubernetes.default.svc/other"},
    {"profiles": [{**policy()["profiles"][0], "scanner": "semgrep"}]},
    {"profiles": [policy()["profiles"][0]] * 2},
])
def test_daemon_rejects_ambiguous_or_unprivileged_configuration(changes):
    from app.execution.worker_admission_service import BrokerPolicy

    assert BrokerPolicy.model_validate(policy()).caller_uid == 10001
    with pytest.raises(ValidationError):
        BrokerPolicy.model_validate(policy(**changes))


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux kernel peer credentials required")
def test_rootless_listener_enforces_exclusive_restart_and_authenticates_client(tmp_path):
    from app.execution.worker_admission_service import broker_listener
    from app.execution.worker_admission_socket import request_admission, request_worker_lifecycle, serve_connection

    directory = tmp_path / "socket"
    directory.mkdir(mode=0o700)
    path = directory / "broker.sock"
    request = WorkerRequest(profile="acquisition", run_id=str(uuid4()), tenant=str(uuid4()), job=str(uuid4()),
                            repository="https://github.com/example/repository.git", commit="a" * 40)
    expected = ProbeIdentity(request.profile, request.run_id, str(uuid4()))

    class Admission:
        def submit(self, binding, payload, signature):
            assert binding == request and payload == b"proof" and signature == b"sig"
            return expected

        def status(self, binding, uid):
            assert binding == request and uid == expected.uid
            return {"state": "COMPLETED", "production_certification": False}

        def cancel(self, binding, uid):
            assert binding == request and uid == expected.uid
            return {"deletion_requested": True, "cleanup_verified": False}

    with broker_listener(path) as listener:
        with pytest.raises(OSError):
            with broker_listener(path):
                pytest.fail("A second broker took over the live socket")

        def serve_calls():
            for _ in range(3):
                connection, _ = listener.accept()
                with connection:
                    serve_connection(connection, os.getuid(), {("acquisition", None): Admission()})

        worker = Thread(target=serve_calls, daemon=True)
        worker.start()
        assert request_admission(path, os.getuid(), request, b"proof", b"sig") == expected
        state = request_worker_lifecycle(path, os.getuid(), request, expected.uid, "status")
        assert state == {"state": "COMPLETED", "production_certification": False}
        cancel = request_worker_lifecycle(path, os.getuid(), request, expected.uid, "cancel")
        assert cancel == {"deletion_requested": True, "cleanup_verified": False}
        worker.join(3)
        assert not worker.is_alive()
    assert not path.exists()
    path.write_text("unrelated file")
    with pytest.raises(IsolationBrokerError):
        with broker_listener(path):
            pytest.fail("Broker replaced a non-socket file")
    assert path.read_text() == "unrelated file"
