"""Infrastructure-independent identity and lifecycle for isolated workers."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.execution.snapshot_handoff import identity
from app.ingestion.clone import IngestionError, validate_git_branch_name

PROFILES = frozenset({"acquisition", "scanner"})
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class IsolationBrokerError(RuntimeError):
    """Sanitized isolation failure with no control-plane response or credentials."""


def worker_uuid(value: str) -> str:
    try:
        parsed = UUID(value)
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Expected canonical UUIDv4") from None
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError("Expected canonical UUIDv4")
    return value


def require_digest(value: str | None) -> None:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ValueError("A SHA-256 digest is required")


class WorkerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    profile: Literal["acquisition", "scanner"]
    run_id: str = Field(max_length=36)
    tenant: str = Field(max_length=36)
    job: str = Field(max_length=36)
    repository: str = Field(max_length=256)
    commit: str | None = Field(default=None, max_length=40)
    branch: str | None = Field(default=None, max_length=255)
    default_head: bool = False
    retain_snapshot: bool = True
    scanner: Literal["semgrep", "trivy", "osv"] | None = None
    digest: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def check_binding(self) -> "WorkerRequest":
        worker_uuid(self.run_id)
        identity(self.tenant, self.job, self.repository, self.commit if self.commit is not None else "0" * 40)
        if self.default_head != (self.commit is None and self.branch is None):
            raise ValueError("Expected an immutable commit, a branch, or an explicit default-head acquisition")
        if self.profile == "scanner":
            require_digest(self.digest)
            if self.scanner is None or self.commit is None or self.branch is not None or not self.retain_snapshot:
                raise ValueError("A scanner requires an immutable commit and scanner selection")
        elif self.scanner is not None or self.digest is not None:
            raise ValueError("Scanner fields require the scanner profile")
        if self.branch is not None:
            if self.commit is not None:
                raise ValueError("An immutable acquisition request must not include a branch")
            try:
                validate_git_branch_name(self.branch)
            except IngestionError as exc:
                raise ValueError("Invalid acquisition branch") from exc
        return self


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _binding_digest(request: WorkerRequest) -> str:
    return sha256(_canonical(request.model_dump())).hexdigest()


@dataclass(frozen=True)
class WorkerIdentity:
    profile: str
    run_id: str
    uid: str

    def __post_init__(self) -> None:
        if self.profile not in PROFILES:
            raise ValueError("Unknown worker isolation profile")
        worker_uuid(self.run_id)
        try:
            if not self.uid or str(UUID(self.uid)) != self.uid:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid worker UID") from None


class WorkerExecutionProvider(Protocol):
    def submit(self, binding: WorkerRequest, payload: bytes, signature: bytes) -> WorkerIdentity: ...
    def recover(self, binding: WorkerRequest) -> WorkerIdentity: ...
    def status(self, binding: WorkerRequest, uid: str) -> dict: ...
    def cancel(self, binding: WorkerRequest, uid: str) -> dict: ...
