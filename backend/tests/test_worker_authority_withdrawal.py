"""Signed operator authority fixture with independently controlled peer metadata."""

import json
from stat import S_IFDIR, S_IFSOCK
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.execution import isolated_scan, worker_admission_socket


@pytest.mark.parametrize("condition", ["current", "withdrawn", "expired", "bad_signature", "changed_socket", "incomplete_peer"])
def test_live_readiness_proof_fails_closed(condition, tmp_path, monkeypatch):
    root, endpoint = tmp_path, tmp_path / "broker.sock"
    primary = Ed25519PrivateKey.generate()
    authority = primary if condition != "bad_signature" else Ed25519PrivateKey.generate()
    certified = isolated_scan._REQUIRED_PRODUCTION_PROFILES
    broker_uid = 59181
    now = 1000
    node_identity = [42, 17, broker_uid]
    expiry = now if condition == "expired" else now + 10
    proof = isolated_scan._READINESS_DOMAIN + isolated_scan._canonical({
        "broker": node_identity, "issued_at": now - 1, "expires_at": expiry, "profiles": list(certified),
    })
    receipt = root / "readiness.json"
    if condition != "withdrawn":
        receipt.write_text(json.dumps({"payload": proof.hex(), "signature": authority.sign(proof).hex()}))
    settings = SimpleNamespace(
        WORKER_EXECUTION_EXCHANGE=str(root), WORKER_EXECUTION_AUTHORITY_KEY=primary.public_key().public_bytes_raw().hex(),
        WORKER_ADMISSION_SOCKET_PATH=str(endpoint), WORKER_ADMISSION_BROKER_UID=broker_uid,
        is_production=True, SEMGREP_ENABLED=True, TRIVY_ENABLED=True, OSV_SCANNER_ENABLED=True,
    )
    original_lstat = type(root).lstat

    def fixture_lstat(path):
        if path == root:
            return SimpleNamespace(st_mode=S_IFDIR | 0o755, st_uid=0)
        if path == endpoint:
            return SimpleNamespace(st_mode=S_IFSOCK | 0o660, st_uid=broker_uid, st_dev=42,
                                   st_ino=18 if condition == "changed_socket" else 17)
        return original_lstat(path)

    def read_authority(path, limit, *, root_owned):
        assert path == receipt and root_owned
        raw = path.read_bytes()
        assert 0 < len(raw) <= limit
        return raw

    def probe(path, uid, *, require_live_controls):
        assert path == endpoint and uid == broker_uid and require_live_controls
        return certified - {("scanner", "osv")} if condition == "incomplete_peer" else certified

    monkeypatch.setattr(isolated_scan, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(type(root), "lstat", fixture_lstat)
    monkeypatch.setattr(isolated_scan, "_bounded_file", read_authority)
    monkeypatch.setattr(isolated_scan, "time", lambda: now)
    monkeypatch.setattr(worker_admission_socket, "probe_admission_capabilities", probe)

    from app.core.production_readiness import production_isolation_blockers
    assert bool(production_isolation_blockers(settings)) == (condition != "current")
