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
    from app.execution.worker_admission_socket import (
        ProductionWorkerBrokerClient, request_admission, request_worker_lifecycle, serve_connection,
    )
    from types import SimpleNamespace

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

        def recover(self, binding):
            assert binding == request
            return expected

        def cancel(self, binding, uid):
            assert binding == request and uid == expected.uid
            return {"deletion_requested": True, "cleanup_verified": False}

    with broker_listener(path) as listener:
        with pytest.raises(OSError):
            with broker_listener(path):
                pytest.fail("A second broker took over the live socket")

        def serve_calls():
            for _ in range(4):
                connection, _ = listener.accept()
                with connection:
                    serve_connection(connection, os.getuid(), {("acquisition", None): Admission()})

        worker = Thread(target=serve_calls, daemon=True)
        worker.start()
        assert request_admission(path, os.getuid(), request, b"proof", b"sig") == expected
        broker = ProductionWorkerBrokerClient(SimpleNamespace(
            WORKER_ADMISSION_SOCKET_PATH=str(path), WORKER_ADMISSION_BROKER_UID=os.getuid(),
        ))
        assert broker.recover(request) == expected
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


def test_production_broker_client_and_boundaries_fail_closed_when_unconfigured():
    from types import SimpleNamespace
    from app.analysis.base import external_scanner_execution_allowed
    from app.core.production_readiness import production_isolation_blockers
    from app.execution.worker_admission_socket import (
        ProductionWorkerBrokerClient,
        configured_admission_profiles,
    )
    from app.ingestion.acquisition_boundary import acquisition_boundary_available

    unconfigured = SimpleNamespace(
        is_production=True,
        WORKER_ADMISSION_SOCKET_PATH="",
        WORKER_ADMISSION_BROKER_UID=None,
    )
    assert configured_admission_profiles(unconfigured) == frozenset()
    assert acquisition_boundary_available(unconfigured) is False
    assert external_scanner_execution_allowed(unconfigured) is False
    assert production_isolation_blockers(unconfigured) == (
        "ACQUISITION_HARD_QUOTA_EGRESS_UNAVAILABLE",
        "EXTERNAL_SCANNER_ISOLATION_UNAVAILABLE",
    )
    with pytest.raises(IsolationBrokerError):
        ProductionWorkerBrokerClient(unconfigured)


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux kernel peer credentials required")
@pytest.mark.asyncio
async def test_live_peer_authenticated_broker_does_not_certify_production_execution(
    monkeypatch, tmp_path
):
    from threading import Event
    from types import SimpleNamespace
    from fastapi import Response
    from app.analysis.adapters.semgrep import SemgrepAdapter
    from app.analysis.base import external_scanner_execution_allowed
    from app.api.routes import health as health_routes
    from app.core.production_readiness import production_isolation_blockers
    from app.execution.worker_admission_service import broker_listener
    from app.execution.worker_admission_socket import (
        ProductionWorkerBrokerClient,
        probe_admission_capabilities,
        serve_connection,
    )
    from app.ingestion.acquisition_boundary import acquisition_boundary_available
    from app.observability import operations as ops_module

    directory = tmp_path / "sock"
    directory.mkdir(mode=0o700)
    path = directory / "broker.sock"
    admissions = {("acquisition", None): object(), ("scanner", "trivy"): object()}
    stop = Event()

    with broker_listener(path) as listener:
        listener.settimeout(0.2)

        def serve_loop():
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with connection:
                    serve_connection(connection, os.getuid(), admissions)

        worker = Thread(target=serve_loop, daemon=True)
        worker.start()
        try:
            assert probe_admission_capabilities(path, os.getuid()) == frozenset(admissions.keys())
            assert probe_admission_capabilities(path, os.getuid() + 1) == frozenset()

            prod_settings = SimpleNamespace(
                is_production=True,
                WORKER_ADMISSION_SOCKET_PATH=str(path),
                WORKER_ADMISSION_BROKER_UID=os.getuid(),
                SCANNER_TIMEOUT_SECONDS=5,
            )
            assert ProductionWorkerBrokerClient(prod_settings).available_profiles() == frozenset(admissions.keys())
            assert acquisition_boundary_available(prod_settings) is False
            assert external_scanner_execution_allowed(prod_settings) is False
            assert production_isolation_blockers(prod_settings) == (
                "ACQUISITION_HARD_QUOTA_EGRESS_UNAVAILABLE",
                "EXTERNAL_SCANNER_ISOLATION_UNAVAILABLE",
            )

            class FakeDB:
                def execute(self, *_args, **_kwargs):
                    return 1

            async def ready_checkpointer(_settings):
                return {"ready": True}

            monkeypatch.setattr(health_routes, "get_settings", lambda: prod_settings)
            monkeypatch.setattr("app.analysis.base.get_settings", lambda: prod_settings)
            monkeypatch.setattr(ops_module, "schema_readiness", lambda _db: {"ready": True})
            monkeypatch.setattr(ops_module, "check_checkpointer_readiness", ready_checkpointer)

            unqualified_response = Response()
            assert await health_routes.readiness(unqualified_response, FakeDB()) == {"status": "not_ready"}
            assert unqualified_response.status_code == 503

            # Even with a verified remote worker broker, direct local scanner subprocesses remain forbidden.
            scanner = SemgrepAdapter()
            local_scan = await scanner.scan(str(tmp_path))
            assert local_scan.status.value == "UNAVAILABLE"
            with pytest.raises(RuntimeError, match="Direct local scanner subprocesses are forbidden"):
                await scanner._execute_command(["semgrep"], str(tmp_path))

            # A change in configured profiles still cannot certify execution.
            admissions.pop(("scanner", "trivy"))
            degraded_response = Response()
            assert await health_routes.readiness(degraded_response, FakeDB()) == {"status": "not_ready"}
            assert degraded_response.status_code == 503
        finally:
            stop.set()
            worker.join(3)
            assert not worker.is_alive()

    stopped_response = Response()
    assert await health_routes.readiness(stopped_response, FakeDB()) == {"status": "not_ready"}
    assert stopped_response.status_code == 503


@pytest.mark.parametrize("scanners", [("trivy",), ("semgrep", "trivy", "osv")])
def test_configured_profiles_without_execution_authority_fail_release_gate(monkeypatch, scanners):
    from types import SimpleNamespace
    from app.cli.production_preflight import check_production_release_capabilities
    from app.execution import worker_admission_socket
    from app.ingestion.acquisition_boundary import acquisition_boundary_available

    profiles = frozenset([("acquisition", None), *(("scanner", tool) for tool in scanners)])
    monkeypatch.setattr(worker_admission_socket, "configured_admission_profiles", lambda _settings: profiles)
    settings = SimpleNamespace(is_production=True)
    assert acquisition_boundary_available(settings) is False
    assert check_production_release_capabilities(settings).blocked_codes == (
        "ACQUISITION_HARD_QUOTA_EGRESS_UNAVAILABLE",
        "EXTERNAL_SCANNER_ISOLATION_UNAVAILABLE",
    )
