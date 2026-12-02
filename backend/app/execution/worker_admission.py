"""Verify independent admission evidence before submitting a fixed worker Job.

The broker owns its public key, enforcement identity and replay database. The
independent provisioner measures and signs the controls. This module does not
perform those measurements or confer production readiness.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from time import time
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.execution.kubernetes_isolation import IsolationBrokerError, KubernetesProbeBroker, ProbeIdentity, _uuid
from app.execution.kubernetes_worker_jobs import DIGEST, worker_job
from app.execution.snapshot_handoff import identity

_RECEIPT_DOMAIN = b"repolens.worker-admission.v1\n"
_MAX_RECEIPT_AGE = 60
_MAX_RECEIPT_BYTES = 2048


class WorkerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    profile: Literal["acquisition", "scanner"]
    run_id: str = Field(max_length=36)
    tenant: str = Field(max_length=36)
    job: str = Field(max_length=36)
    repository: str = Field(max_length=256)
    commit: str = Field(max_length=40)
    scanner: Literal["semgrep", "trivy", "osv"] | None = None
    digest: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def check_binding(self) -> WorkerRequest:
        _uuid(self.run_id)
        identity(self.tenant, self.job, self.repository, self.commit)
        if self.profile == "scanner":
            require_digest(self.digest)
            if self.scanner is None:
                raise ValueError("Scanner selection is required")
        elif self.scanner is not None or self.digest is not None:
            raise ValueError("Scanner fields require the scanner profile")
        return self


def require_digest(value: str | None) -> None:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ValueError("A SHA-256 digest is required")


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _manifest(request: WorkerRequest, options: Mapping[str, str]) -> dict:
    database = options.get("database_sha256")
    if request.scanner in {"trivy", "osv"}:
        require_digest(database)
    elif database is not None:
        raise ValueError("Database identity does not apply to this worker")
    return worker_job(**request.model_dump(), **{key: value for key, value in options.items()
                                                 if key != "database_sha256"})


def _receipt_bytes(manifest: dict, database: str | None, controls: str, issued: int, expires: int) -> bytes:
    return _RECEIPT_DOMAIN + _canonical({"manifest_sha256": sha256(_canonical(manifest)).hexdigest(),
                                        "controls_sha256": controls, "database_sha256": database,
                                        "issued_at": issued, "expires_at": expires})


def receipt_payload(request: WorkerRequest, options: Mapping[str, str], controls: str,
                    issued: int, expires: int) -> bytes:
    """Canonical bytes for an independently verified worker provisioner to sign."""
    require_digest(controls)
    return _receipt_bytes(_manifest(request, options), options.get("database_sha256"), controls, issued, expires)


class WorkerAdmission:
    def __init__(self, scheduler: KubernetesProbeBroker, key: Ed25519PublicKey,
                 replay_db: Path, controls_sha256: str, **options: str) -> None:
        require_digest(controls_sha256)
        self._scheduler = scheduler
        self._key = key
        self._replay_db = replay_db
        self._controls = controls_sha256
        self._options = options

    def _consume(self, run_id: str, issued: int, expires: int) -> None:
        with closing(sqlite3.connect(self._replay_db, timeout=1)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time()
            if not issued <= now < expires:
                raise ValueError("Admission evidence is not current")
            db.execute("CREATE TABLE IF NOT EXISTS worker_admissions "
                       "(run_id TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
            db.execute("DELETE FROM worker_admissions WHERE expires <= ?", (now,))
            db.execute("INSERT INTO worker_admissions (run_id, expires) VALUES (?, ?)", (run_id, expires))

    def submit(self, request: WorkerRequest, payload: bytes, signature: bytes) -> ProbeIdentity:
        try:
            if len(payload) > _MAX_RECEIPT_BYTES or len(signature) != 64 or not payload.startswith(_RECEIPT_DOMAIN):
                raise ValueError("Invalid admission envelope")
            self._key.verify(signature, payload)
            claims = json.loads(payload[len(_RECEIPT_DOMAIN):])
            issued, expires = claims["issued_at"], claims["expires_at"]
            if type(issued) is not int or type(expires) is not int or not 0 < expires - issued <= _MAX_RECEIPT_AGE:
                raise ValueError("Invalid admission lifetime")
            manifest = _manifest(request, self._options)
            expected = _receipt_bytes(manifest, self._options.get("database_sha256"), self._controls, issued, expires)
            if payload != expected:
                raise ValueError("Admission does not match the worker or its enforcement policy")
            self._consume(request.run_id, issued, expires)
        except (InvalidSignature, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
            raise IsolationBrokerError("Worker admission evidence unavailable or invalid") from None
        # Consume before posting. An ambiguous transport failure cannot authorize a second Job.
        return self._scheduler._submit_worker_manifest(manifest, request.profile, request.run_id)
