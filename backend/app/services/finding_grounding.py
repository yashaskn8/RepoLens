"""Canonical evidence grounding invariants for persisted and reported findings.

LLM output is never authoritative for source locations or snippets.  Before a
finding can enter the canonical database, its proposed location is resolved
inside the immutable repository snapshot and the evidence is rebuilt from the
bytes at that commit.  Reports can then validate the persisted attestation
without trusting the model-authored payload.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable

from app.core.config import get_settings
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.schemas import RepositoryManifest
from app.schemas.evidence import Evidence


GROUNDING_SCHEMA_VERSION = "repository-evidence/1.0"
MAX_CANONICAL_SNIPPET_CHARS = 65_536
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def build_grounding_context_notes(
    *,
    commit_sha: str,
    file_path: str,
    start_line: int,
    end_line: int,
    file_sha256: str,
    snippet_sha256: str,
) -> str:
    """Return a machine-verifiable, deterministic evidence attestation."""
    return json.dumps(
        {
            "schema_version": GROUNDING_SCHEMA_VERSION,
            "commit_sha": commit_sha,
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "file_sha256": file_sha256,
            "snippet_sha256": snippet_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def canonicalize_repository_evidences(
    *,
    repo_dir: str,
    commit_sha: str,
    manifest: RepositoryManifest,
    evidences: Iterable[Any],
    persistent_index=None,
    tenant_id: str = "",
) -> list[Evidence]:
    """Rebuild proposed evidences from an exact repository snapshot.

    Invalid, out-of-repository, binary, empty, or out-of-range references are
    discarded.  Returned snippets and locators are authoritative repository
    data; none of the model-authored snippet or explanatory text survives.
    """
    if str(manifest.commit_sha or manifest.commit_hash) != str(commit_sha):
        return []
    max_file_bytes = int(get_settings().MAX_FILE_SIZE_BYTES)
    admitted_files = {entry.path: entry for entry in manifest.files}
    root = Path(repo_dir).resolve(strict=True)
    canonical: list[Evidence] = []
    seen: set[tuple[str, int, int, str]] = set()
    file_bytes_by_path: dict[str, bytes] = {}

    for proposed in evidences:
        raw_path = str(_field(proposed, "file_path", "") or "").strip()
        start_line = _field(proposed, "start_line")
        end_line = _field(proposed, "end_line")
        if not raw_path or not isinstance(start_line, int) or isinstance(start_line, bool):
            continue
        # Canonical manifest paths use forward-slash, repository-relative names.
        # Reject alternate path spellings instead of normalizing model input into
        # a different manifest-authorized file.
        if "\\" in raw_path or raw_path.startswith("/") or any(part == ".." for part in raw_path.split("/")):
            continue
        if start_line < 1:
            continue
        if end_line is None:
            end_line = start_line
        if not isinstance(end_line, int) or isinstance(end_line, bool) or end_line < start_line:
            continue

        try:
            candidate = Path(raw_path)
            resolved = (candidate if candidate.is_absolute() else root / candidate).resolve(strict=True)
            relative_path = resolved.relative_to(root).as_posix()
        except (OSError, RuntimeError, ValueError):
            # Includes missing files, malformed paths, and symlinks/path
            # traversal escaping the repository snapshot.
            continue

        if not resolved.is_file():
            continue

        manifest_entry = admitted_files.get(relative_path)
        if manifest_entry is None and persistent_index is not None and raw_path == relative_path:
            from app.indexing.evidence_authority import resolve_indexed_evidence_file

            manifest_entry = resolve_indexed_evidence_file(
                persistent_index, manifest, relative_path,
                repo_dir=repo_dir, commit_sha=commit_sha, tenant_id=tenant_id,
            )
        if (
            manifest_entry is None
            or manifest_entry.skipped_reason is not None
            or manifest_entry.is_binary
            or manifest_entry.size_bytes > max_file_bytes
        ):
            continue

        file_bytes = file_bytes_by_path.get(relative_path)
        if file_bytes is None:
            try:
                disk_size = resolved.stat().st_size
                if disk_size > max_file_bytes:
                    continue
                if not manifest_entry.content_sha256 and disk_size != manifest_entry.size_bytes:
                    continue
                with resolved.open("rb") as source:
                    raw_bytes = source.read(max_file_bytes + 1)
                if len(raw_bytes) > max_file_bytes:
                    continue
                if manifest_entry.content_sha256:
                    matched = match_attested_bytes(
                        raw_bytes,
                        expected_size=manifest_entry.size_bytes,
                        expected_sha256=manifest_entry.content_sha256,
                    )
                    if matched is None:
                        continue
                    file_bytes = matched
                else:
                    if len(raw_bytes) != manifest_entry.size_bytes:
                        continue
                    file_bytes = raw_bytes
            except OSError:
                continue
            file_bytes_by_path[relative_path] = file_bytes
        if b"\x00" in file_bytes:
            continue

        source_lines = file_bytes.decode("utf-8", errors="replace").splitlines()
        if end_line > len(source_lines):
            continue
        snippet = "\n".join(source_lines[start_line - 1 : end_line])
        if not snippet.strip() or len(snippet) > MAX_CANONICAL_SNIPPET_CHARS:
            continue

        snippet_sha256 = hashlib.sha256(snippet.encode("utf-8")).hexdigest()
        dedupe_key = (relative_path, start_line, end_line, snippet_sha256)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        file_sha256 = hashlib.sha256(file_bytes).hexdigest()
        evidence_id = _field(proposed, "id")
        evidence_payload = {
            "file_path": relative_path,
            "start_line": start_line,
            "end_line": end_line,
            "code_snippet": snippet,
            "context_notes": build_grounding_context_notes(
                commit_sha=str(commit_sha),
                file_path=relative_path,
                start_line=start_line,
                end_line=end_line,
                file_sha256=file_sha256,
                snippet_sha256=snippet_sha256,
            ),
        }
        if evidence_id is not None:
            evidence_payload["id"] = evidence_id
        try:
            canonical.append(Evidence.model_validate(evidence_payload))
        except (TypeError, ValueError):
            continue

    return canonical


def is_deterministically_grounded_evidence(
    evidence: Any,
    *,
    expected_commit_sha: str | None = None,
) -> bool:
    """Validate a persisted evidence record against its canonical attestation."""
    file_path = str(_field(evidence, "file_path", "") or "").strip()
    snippet = str(_field(evidence, "code_snippet", "") or "")
    start_line = _field(evidence, "start_line")
    end_line = _field(evidence, "end_line")
    notes = _field(evidence, "context_notes")
    if (
        not file_path
        or not snippet.strip()
        or len(snippet) > MAX_CANONICAL_SNIPPET_CHARS
        or not isinstance(start_line, int)
        or isinstance(start_line, bool)
        or start_line < 1
        or not isinstance(end_line, int)
        or isinstance(end_line, bool)
        or end_line < start_line
        or not isinstance(notes, str)
    ):
        return False

    try:
        attestation = json.loads(notes)
    except (TypeError, ValueError):
        return False
    if not isinstance(attestation, dict):
        return False
    if attestation.get("schema_version") != GROUNDING_SCHEMA_VERSION:
        return False
    if expected_commit_sha and attestation.get("commit_sha") != expected_commit_sha:
        return False
    if (
        attestation.get("file_path") != file_path
        or attestation.get("start_line") != start_line
        or attestation.get("end_line") != end_line
    ):
        return False

    file_sha256 = str(attestation.get("file_sha256") or "")
    snippet_sha256 = str(attestation.get("snippet_sha256") or "")
    if not _HEX_SHA256.fullmatch(file_sha256) or not _HEX_SHA256.fullmatch(snippet_sha256):
        return False
    return hashlib.sha256(snippet.encode("utf-8")).hexdigest() == snippet_sha256


def is_canonical_confirmed_finding(
    finding: Any,
    *,
    expected_commit_sha: str | None = None,
) -> bool:
    """Return whether a finding is safe to expose as verified canonical truth."""
    verdict = _field(finding, "verification_verdict")
    verdict_value = getattr(verdict, "value", verdict)
    if str(verdict_value or "").upper() != "CONFIRMED":
        return False
    evidences = list(_field(finding, "evidences", []) or [])
    return bool(evidences) and all(
        is_deterministically_grounded_evidence(
            evidence,
            expected_commit_sha=expected_commit_sha,
        )
        for evidence in evidences
    )


def reattest_evidence(
    evidence: Any,
    *,
    repo_dir: str,
    commit_sha: str,
    manifest: RepositoryManifest,
) -> bool:
    """Re-read repository bytes and compare one evidence record exactly."""
    canonical = canonicalize_repository_evidences(
        repo_dir=repo_dir,
        commit_sha=commit_sha,
        manifest=manifest,
        evidences=[evidence],
    )
    if not canonical:
        return False
    expected = canonical[0]
    return (
        expected.file_path == _field(evidence, "file_path")
        and expected.start_line == _field(evidence, "start_line")
        and expected.end_line == _field(evidence, "end_line")
        and expected.code_snippet == _field(evidence, "code_snippet")
        and expected.context_notes == _field(evidence, "context_notes")
    )
