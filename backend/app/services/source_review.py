"""Bounded, model-free verification of repository source locations."""

from __future__ import annotations

import hashlib
import re
import time
from contextlib import contextmanager
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, PendingRollbackError

from app.agent_runtime.deepresolve_source_index import (
    BoundedRead,
    retrieve_source_locations,
    source_index_db_failure,
)
from app.core.config import get_settings
from app.execution.application import (
    WorkSubmissionService,
    canonical_request_digest,
    deterministic_resource_id,
)
from app.execution.context import assert_current_claim, new_execution_session
from app.execution.cooperative import check_stop_requested
from app.execution.types import (
    TERMINAL_STATES,
    DomainOutcome,
    EnqueueResult,
    ExecutionState,
    FailureCode,
    RequestBudget,
    ResourceProfile,
    WorkKind,
)
from app.indexing.persistent import IndexLimits, PersistentIndex, identity
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.classification import FileClass, classify_file
from app.ingestion.git_inventory import GitInventory, InventoryBound
from app.ingestion.parser import parse_file, parse_syntax_tree
from app.ingestion.snapshot import SnapshotError, get_snapshot_service
from app.models.execution import WorkItemModel
from app.models.intelligence import IndexPinModel, IndexSnapshotModel
from app.models.repository_chat import RepositoryChatModel
from app.models.scan import ScanModel
from app.security.redaction import redact_secrets

MAX_FILES = 4
MAX_FILE_BYTES = 64 * 1024
LANGUAGES = {"py": "python", "js": "javascript", "jsx": "javascript", "ts": "typescript", "tsx": "tsx"}


class SourceTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    path: str | None = Field(default=None, min_length=1, max_length=320)
    symbol: str | None = Field(default=None, pattern=r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")

    @model_validator(mode="after")
    def check_scope(self):
        if not (self.path or self.symbol):
            raise ValueError("Choose a source path or an exact symbol.")
        if self.path:
            try:
                GitInventory.validate_path(self.path)
            except InventoryBound as exc:
                raise ValueError("Use a repository-relative source path.") from exc
            if (not re.fullmatch(r"[A-Za-z0-9_./@+-]+", self.path) or len(self.path.split("/")) > 16
                    or _language(self.path) is None):
                raise ValueError("Use a supported Python, JavaScript, JSX or TypeScript source path.")
        return self


class SourceReference(BaseModel):
    path: str
    language: str
    start: int
    end: int
    blob: str
    sha256: str
    projection: str
    symbol: str | None = None


class SourceReview(BaseModel):
    revision: str
    snapshot: str | None = None
    status: Literal["VERIFIED_SOURCE", "UNKNOWN"] = "UNKNOWN"
    evidence: list[SourceReference] = Field(default_factory=list)
    operations: list[str] = Field(default_factory=list)
    files_examined: int = 0
    limitations: list[str] = Field(default_factory=list)


def _language(path: str) -> str | None:
    return LANGUAGES.get(path.rsplit(".", 1)[-1].lower())


def _pinned_snapshot(db, scan) -> str | None:
    if not scan.owner_user_id or scan.status != "COMPLETED" or not re.fullmatch(r"[0-9a-f]{40}", scan.commit_hash or ""):
        return None
    rows = BoundedRead(db).rows(select(IndexSnapshotModel.id).join(
        IndexPinModel, IndexPinModel.snapshot_id == IndexSnapshotModel.id,
    ).where(
        IndexPinModel.tenant_id == scan.owner_user_id, IndexPinModel.referrer_id == f"scan:{scan.id}",
        IndexSnapshotModel.tenant_id == scan.owner_user_id,
        IndexSnapshotModel.repository_id == identity(scan.repository_url),
        IndexSnapshotModel.commit_sha == scan.commit_hash, IndexSnapshotModel.status == "SEALED",
    ).limit(2))
    return rows[0][0] if len(rows) == 1 else None


def _planned_paths(db, scan, target: SourceTarget, limitations: list[str]) -> list[str]:
    if target.path:
        return [target.path]
    candidates = retrieve_source_locations(db, tenant=scan.owner_user_id, repository_url=scan.repository_url,
        revision=scan.commit_hash, scan_id=scan.id, anchor_texts=(target.symbol,))
    if candidates["source_index_status"] == "UNAVAILABLE":
        limitations.extend(reason for reason in candidates["source_index_limitations"]
                           if reason.startswith("SOURCE_INDEX_") or reason in {"SOURCE_DATABASE_CONTENTION", "SOURCE_INVALID_TRANSACTION"})
    return list(dict.fromkeys(row["file_path"] for row in candidates["source_candidates"]
                              if row["channel"] == "SOURCE_EXACT_SYMBOL"))[:MAX_FILES]


class SourceReadError(ValueError):
    """A fixed, public diagnostic for a failed source-authority check."""


def source_failure_code(exc: Exception) -> str:
    if isinstance(exc, SourceReadError):
        return str(exc)
    if isinstance(exc, (DBAPIError, PendingRollbackError)):
        return source_index_db_failure(exc)
    if isinstance(exc, SnapshotError):
        return "SOURCE_GIT_ACQUISITION_FAILED"
    if isinstance(exc, InventoryBound):
        if str(exc) == "SOURCE_INDEX_BUDGET":
            return "SOURCE_INDEX_QUERY_TIMEOUT"
        return "SOURCE_GIT_INVENTORY_UNAVAILABLE"
    if str(exc) == "SOURCE_INDEX_BUDGET":
        return "SOURCE_INDEX_QUERY_TIMEOUT"
    return "SOURCE_AUTHORITY_UNAVAILABLE"


@contextmanager
def open_verified_index(db, scan, snapshot: str):
    """Open the exact acquired commit under the already-authorized sealed pin."""
    with get_snapshot_service().snapshot_context(scan.id, db=db) as workspace:
        check_stop_requested()
        index = PersistentIndex(db, tenant_id=scan.owner_user_id, repository_url=scan.repository_url,
                                repo_dir=workspace, commit_sha=scan.commit_hash,
                                limits=IndexLimits(max_file_bytes=get_settings().MAX_FILE_SIZE_BYTES))
        try:
            row = db.get(IndexSnapshotModel, snapshot)
            if row is None or row.policy_digest != index.producer:
                raise SourceReadError("SOURCE_INDEX_PRODUCER_MISMATCH")
            index.open_snapshot(snapshot)
            try:
                commit = index.inventory.read_object(scan.commit_hash, kind="commit", max_bytes=262_144)
                commit_oid = hashlib.sha1(f"commit {len(commit)}\0".encode("ascii") + commit).hexdigest()
                header = commit.split(b"\n", 1)[0]
                if commit_oid != scan.commit_hash or not header.startswith(b"tree "):
                    raise SourceReadError("SOURCE_GIT_OBJECT_INTEGRITY")
                root = index.inventory.validate_oid(header[5:].decode("ascii"))
            except (InventoryBound, UnicodeError) as exc:
                raise SourceReadError("SOURCE_GIT_OBJECT_INTEGRITY") from exc
            yield index, root
        finally:
            index.close()


def read_verified_file(index: PersistentIndex, root: str, path: str, *,
                       max_bytes: int = MAX_FILE_BYTES) -> tuple[SourceReference, bytes]:
    language = _language(path)
    if language is None or len(path.split("/")) > 16:
        raise SourceReadError("SOURCE_UNSUPPORTED_PATH")
    entry = index.file_entry(path)
    if entry is None or entry.path != path:
        raise SourceReadError("SOURCE_PATH_NOT_IN_SNAPSHOT")
    if not 0 < entry.size_bytes <= max_bytes:
        raise SourceReadError("SOURCE_SIZE_LIMIT")
    projection = index.file_projection(path)
    if (projection is None or projection.payload.get("source_sha256") != projection.content_hash
            or projection.payload.get("file", {}).get("path") != path):
        raise SourceReadError("SOURCE_PROJECTION_UNAVAILABLE")
    try:
        tree_entry = index.inventory.path_entry(root, path)
        if (tree_entry is None or tree_entry.mode != entry.mode or tree_entry.object_id != entry.object_id
                or tree_entry.kind != "blob" or tree_entry.mode not in {"100644", "100755"}):
            raise SourceReadError("SOURCE_GIT_OBJECT_INTEGRITY")
        if entry.size_bytes > MAX_FILE_BYTES:
            raw = index.inventory.read_attested_blob(entry.object_id, size=entry.size_bytes,
                                                      sha256=projection.content_hash)
        else:
            raw = index.inventory.read_object(entry.object_id, kind="blob", max_bytes=MAX_FILE_BYTES)
            oid = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
            if oid != entry.object_id or match_attested_bytes(raw, expected_size=entry.size_bytes,
                                                              expected_sha256=projection.content_hash) != raw:
                raise SourceReadError("SOURCE_GIT_OBJECT_INTEGRITY")
    except InventoryBound as exc:
        raise SourceReadError("SOURCE_GIT_OBJECT_INTEGRITY") from exc
    classification = classify_file(path, language=language, sample=raw[:2048], mode=tree_entry.mode)
    if classification.classification not in {FileClass.SOURCE, FileClass.TEST} or entry.classification != classification.classification.value:
        raise SourceReadError("SOURCE_CLASSIFICATION_MISMATCH")
    lines = raw.count(b"\n") + int(not raw.endswith(b"\n"))
    return SourceReference(path=redact_secrets(path), language=language, blob=entry.object_id,
                           sha256=projection.content_hash, projection=projection.id, start=1, end=lines), raw


def _read_reference(index: PersistentIndex, root: str, path: str, symbol: str | None, operations: list[str]) -> list[SourceReference]:
    reference, raw = read_verified_file(index, root, path)
    if "VERIFY_GIT_SOURCE" not in operations:
        operations.append("VERIFY_GIT_SOURCE")
    if symbol is None:
        return [reference]
    if "PARSE_STATIC_DECLARATIONS" not in operations:
        operations.append("PARSE_STATIC_DECLARATIONS")
    syntax = parse_syntax_tree(reference.language, raw)
    if syntax is None or syntax.has_error:
        raise SourceReadError("SOURCE_PARSER_FAILED")
    symbols = parse_file(path, reference.language, raw)
    return [reference.model_copy(update={"start": item.start_line, "end": item.end_line, "symbol": symbol})
            for item in symbols if item.name == symbol and 1 <= item.start_line <= item.end_line <= reference.end][:8]


def review_source(db, scan, target: SourceTarget) -> SourceReview:
    """Read source at a completed scan pin and report static source facts."""
    result = SourceReview(revision=scan.commit_hash or "", limitations=["STATIC_SOURCE_ONLY"])
    try:
        result.snapshot = _pinned_snapshot(db, scan)
        if not result.snapshot:
            result.limitations.append("SEALED_SCAN_PIN_UNAVAILABLE")
            return result
        paths = _planned_paths(db, scan, target, result.limitations)
        if not paths:
            result.limitations.append("EXACT_INDEXED_SYMBOL_UNAVAILABLE")
            return result
        result.operations.append("PLAN_EXACT_SOURCE")
        check_stop_requested()
        deadline = time.monotonic() + 90
        with open_verified_index(db, scan, result.snapshot) as (index, root):
            result.operations.append("ACQUIRE_EXACT_REVISION")
            for path in paths:
                check_stop_requested()
                if time.monotonic() >= deadline:
                    result.limitations.append("SOURCE_REVIEW_DEADLINE")
                    break
                result.files_examined += 1
                try:
                    result.evidence.extend(_read_reference(index, root, path, target.symbol, result.operations))
                except SourceReadError as exc:
                    result.limitations.append(source_failure_code(exc))
        if _pinned_snapshot(db, scan) != result.snapshot:
            result.evidence.clear()
            result.limitations.append("SCAN_PIN_CHANGED")
        elif result.evidence:
            result.status = "VERIFIED_SOURCE"
        else:
            result.limitations.append("SOURCE_MATCH_NOT_ESTABLISHED")
    except (DBAPIError, PendingRollbackError, InventoryBound, SnapshotError, OSError, ValueError, KeyError, TypeError) as exc:
        result.evidence.clear()
        result.limitations.append(source_failure_code(exc))
    return result


def target_from_question(question: str, previous: dict) -> SourceTarget | None:
    subject = re.fullmatch(r"\s*(?:please\s+)?(?:verify|check)\s+(?:the\s+)?source(?:\s+(?:for\s+|of\s+)?(.*?))?[.!?]?\s*", question, re.I)
    follow_up = (previous.get("intent") in {"source", "dependency"} and re.fullmatch(
        r"\s*(?:can you\s+)?(?:independently\s+)?verify\s+(?:that|this|it|this location|that location|your conclusion)[.!?]?\s*",
        question, re.I))
    if not (subject or follow_up):
        return None
    named = subject.group(1) if subject else None
    anchor = (named or previous.get("anchor") or "").strip().strip("`")
    if not anchor:
        return None
    try:
        return SourceTarget(path=anchor) if "." in anchor else SourceTarget(symbol=anchor)
    except ValueError:
        return None


def causal_investigation_allowed(settings) -> bool:
    """Admit deterministic causal investigation only when opt-in and safety boundaries hold.

    Non-production requires DEEPRESOLVE_PREVIEW_ENABLED. Production additionally
    requires deterministic model-free execution (zero LLM inference) and verified
    host acquisition isolation enforcement (fails closed when unavailable).
    """
    if not getattr(settings, "DEEPRESOLVE_PREVIEW_ENABLED", False):
        return False
    if not getattr(settings, "is_production", False):
        return True
    if getattr(settings, "AI_EXECUTION_MODE", None) != "DETERMINISTIC":
        return False
    if getattr(settings, "LOCAL_LLM_ENABLED", False):
        return False
    from app.ingestion.acquisition_boundary import acquisition_boundary_available
    return bool(acquisition_boundary_available(settings))


def submit_source_review(db, chat: RepositoryChatModel, target: SourceTarget, *, prior_job_id: str | None = None):
    settings = get_settings()
    if not causal_investigation_allowed(settings):
        raise ValueError("Source review requires the opt-in development preview or verified production boundary.")
    scope = {"chat": chat.id, "scan": chat.scan_id, "revision": chat.revision, "target": target.model_dump()}
    digest = canonical_request_digest(scope)
    operation_key = digest
    if prior_job_id:
        prior = db.get(WorkItemModel, prior_job_id)
        if (prior is not None and prior.tenant_id == chat.owner_user_id and prior.work_kind == WorkKind.SOURCE_REVIEW.value
                and prior.request_digest == digest):
            state = ExecutionState(prior.state)
            if state not in TERMINAL_STATES or (prior.outcome_detail or {}).get("status") == "VERIFIED_SOURCE":
                return EnqueueResult(prior.id, state, reused=True)
            operation_key = canonical_request_digest({"source_review": digest, "attempt": "retry"})
    return WorkSubmissionService(settings).submit(
        db, tenant_id=chat.owner_user_id, actor_id=chat.owner_user_id, request_id=str(uuid4()),
        work_kind=WorkKind.SOURCE_REVIEW, resource_type="SOURCE_REVIEW",
        resource_id=deterministic_resource_id(chat.owner_user_id, "source-review", digest),
        request_payload=scope, idempotency_key=operation_key,
        resource_profile=ResourceProfile.CHANGE_ANALYSIS, budget=RequestBudget(max_wall_clock_seconds=180),
        max_attempts=1,
    ).result


def source_review_scope(db, work):
    request = work.request_payload
    if not isinstance(request, dict):
        return None
    return (db.query(ScanModel).join(RepositoryChatModel, RepositoryChatModel.scan_id == ScanModel.id)
            .filter(RepositoryChatModel.id == request.get("chat"), RepositoryChatModel.owner_user_id == work.tenant_id,
                    RepositoryChatModel.revision == request.get("revision"), ScanModel.id == request.get("scan"),
                    ScanModel.owner_user_id == work.tenant_id, ScanModel.status == "COMPLETED",
                    ScanModel.commit_hash == request.get("revision")).first())


def run_source_review_job(claim):
    from app.execution.dispatcher import DomainWorkFailed, WorkHandlerResult

    assert_current_claim(work_kind=WorkKind.SOURCE_REVIEW.value, resource_id=claim.resource_id,
                         tenant_id=claim.tenant_id, required=True)
    with new_execution_session() as db:
        work = db.get(WorkItemModel, claim.work_item_id)
        if work is None or work.tenant_id != claim.tenant_id:
            raise DomainWorkFailed(FailureCode.SNAPSHOT_POLICY_VIOLATION, "Source review scope is unavailable.", retryable=False)
        scope = source_review_scope(db, work)
        settings = get_settings()
        if scope is None or not causal_investigation_allowed(settings):
            raise DomainWorkFailed(FailureCode.SNAPSHOT_POLICY_VIOLATION, "Source review scope is unavailable.", retryable=False)
        report = review_source(db, scope, SourceTarget.model_validate(work.request_payload["target"]))
        check_stop_requested()
        return WorkHandlerResult(
            outcome=DomainOutcome.BOUNDED, coverage_summary={"files_examined": report.files_examined},
            outcome_detail=report.model_dump(mode="json"),
        )
