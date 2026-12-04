"""Host-operated launcher for the local worker admission socket."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import socket
import ssl
import stat
from typing import Literal
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.execution.kubernetes_isolation import IsolationBrokerError, KubernetesProbeBroker
from app.execution.kubernetes_worker_jobs import worker_job
from app.execution.worker_admission import WorkerAdmission, require_digest
from app.execution.worker_admission_socket import serve_connection


class ProfilePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    profile: Literal["acquisition", "scanner"]
    scanner: Literal["semgrep", "trivy", "osv"] | None = None
    controls_sha256: str
    image: str = Field(max_length=512)
    proxy_ip: str | None = None
    binary_sha256: str | None = None
    config_sha256: str | None = None
    database_sha256: str | None = None
    require_live_controls: bool = False

    def options(self) -> dict[str, str | bool]:
        return self.model_dump(exclude={"profile", "scanner", "controls_sha256"}, exclude_none=True)

    @model_validator(mode="after")
    def check_profile(self) -> ProfilePolicy:
        require_digest(self.controls_sha256)
        # A render-only schema check uses the same validation as real submissions.
        placeholder = "00000000-0000-4000-8000-000000000000"
        worker_job(profile=self.profile, scanner=self.scanner, run_id=placeholder, tenant=placeholder,
                   job=placeholder, repository="https://github.com/example/schema.git", commit="0" * 40,
                   digest="0" * 64 if self.profile == "scanner" else None, **self.options())
        return self


class BrokerPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    caller_uid: int = Field(gt=0, lt=2**32 - 1)
    authority_key: str
    kubernetes_origin: str = Field(max_length=256)
    credentials_directory: str = Field(max_length=240)
    socket_path: str = Field(max_length=100)
    replay_db: str = Field(max_length=240)
    profiles: list[ProfilePolicy] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def check_host_boundary(self) -> BrokerPolicy:
        require_digest(self.authority_key)
        endpoint = urlsplit(self.kubernetes_origin)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                or endpoint.path not in {"", "/"} or endpoint.query or endpoint.fragment
                or endpoint.port == 0):
            raise ValueError("A TLS Kubernetes origin is required")
        for value in (self.credentials_directory, self.socket_path, self.replay_db):
            path = PurePosixPath(value)
            if not path.is_absolute() or ".." in path.parts or len(path.parts) < 3 or str(path) != value:
                raise ValueError("Host policy paths must be canonical and absolute")
        if len({(item.profile, item.scanner) for item in self.profiles}) != len(self.profiles):
            raise ValueError("Duplicate isolation profile")
        return self


def _read_root_policy(path: Path) -> BrokerPolicy:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        attributes = os.fstat(source.fileno())
        if (attributes.st_uid != 0 or not stat.S_ISREG(attributes.st_mode) or attributes.st_mode & 0o022
                or attributes.st_size > 32 * 1024):
            raise IsolationBrokerError("Isolation policy must be a protected root-owned file")
        encoded = source.read(32 * 1024 + 1)
    if len(encoded) > 32 * 1024:
        raise IsolationBrokerError("Isolation policy is oversized")
    return BrokerPolicy.model_validate_json(encoded)


def _check_directory(path: Path, forbidden_mode: int) -> None:
    attributes = path.lstat()
    if (not stat.S_ISDIR(attributes.st_mode) or attributes.st_uid != os.geteuid()
            or attributes.st_mode & forbidden_mode):
        raise IsolationBrokerError("Broker directory must be owned and controlled by its service account")


@contextmanager
def broker_listener(path: Path):
    from fcntl import LOCK_EX, LOCK_NB, flock

    _check_directory(path.parent, 0o022)
    fd = os.open(path.with_name(path.name + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        flock(lock, LOCK_EX | LOCK_NB)
        try:
            existing = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.geteuid():
                raise IsolationBrokerError("Broker will only replace its own stale socket")
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(path))
            try:
                path.chmod(0o660)
                listener.listen(8)
                yield listener
            finally:
                path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=Path("/etc/repolens/isolation/worker-admission.json"))
    args = parser.parse_args()
    try:
        if not hasattr(socket, "SO_PEERCRED") or os.geteuid() == 0:
            raise IsolationBrokerError("A dedicated Linux service account is required")
        policy = _read_root_policy(args.policy)
        replay_db = Path(policy.replay_db)
        _check_directory(replay_db.parent, 0o077)
        credentials = Path(policy.credentials_directory)
        tls = ssl.create_default_context(cafile=str(credentials / "ca.crt"))
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy.authority_key))
        with httpx.Client(base_url=policy.kubernetes_origin, verify=tls, trust_env=False, follow_redirects=False,
                          timeout=httpx.Timeout(10, connect=3)) as client:
            scheduler = KubernetesProbeBroker(client, lambda: (credentials / "token").read_text())
            admissions = {(item.profile, item.scanner): WorkerAdmission(scheduler, public_key, replay_db,
                                                                        item.controls_sha256, **item.options())
                          for item in policy.profiles}
            with broker_listener(Path(policy.socket_path)) as listener:
                while True:
                    connection, _ = listener.accept()
                    with connection:
                        serve_connection(connection, policy.caller_uid, admissions)
    except (IsolationBrokerError, OSError, ValueError):
        print("Trusted worker admission service unavailable.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
